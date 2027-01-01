//! A cache for DNS records.
//!
//! This is an internal implementation, not visible to the public API.

#[cfg(feature = "logging")]
use crate::log::{debug, trace};
use crate::{
    dns_parser::{DnsAddress, DnsPointer, DnsRecordBox, DnsSrv, InterfaceId, RRType},
    service_info::{split_sub_domain, MyIntf},
    ScopedIp,
};
use std::{
    collections::{HashMap, HashSet},
    ops::BitOr,
    time::{Duration, Instant},
};

/// Bitflags-style type for filtering by IP version.
#[derive(Clone, Copy)]
pub(crate) struct IpType(u8);

impl IpType {
    pub const V4: Self = Self(0b01);
    pub const V6: Self = Self(0b10);
    pub const BOTH: Self = Self(0b11);

    fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for IpType {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

/// The result of removing records on a specific interface, or expired records.
pub(crate) struct RemovalResult {
    /// Map of ty_domain -> set of fully removed instance names.
    pub(crate) removed_instances: HashMap<String, HashSet<String>>,
    /// Set of instance names that lost records but are still there.
    pub(crate) modified_instances: HashSet<String>,
}

/// Associate a DnsRecord with the interface it was received on.
pub(crate) struct DnsRecordIntf {
    pub(crate) record: DnsRecordBox,
    pub(crate) src_intf: InterfaceId,
}

/// A cache for all types of DNS records.
///
/// Records are kept per interface: the same record received on two interfaces has
/// two entries. They can come from two different hosts, as names only need to be
/// unique on one link (RFC 6762 section 14).
pub(crate) struct DnsCache {
    /// DnsPointer records indexed by ty_domain
    ptr: HashMap<String, Vec<DnsRecordIntf>>,

    /// DnsSrv records indexed by the fullname of an instance
    srv: HashMap<String, Vec<DnsRecordIntf>>,

    /// DnsTxt records indexed by the fullname of an instance
    txt: HashMap<String, Vec<DnsRecordIntf>>,

    /// DnsAddr records indexed by the hostname in lowercase.
    addr: HashMap<String, Vec<DnsRecordIntf>>,

    /// Negative responses:
    /// A map from "instance fullname" to DnsNSec.
    nsec: HashMap<String, Vec<DnsRecordIntf>>,
}

impl DnsCache {
    pub(crate) fn new() -> Self {
        Self {
            ptr: HashMap::new(),
            srv: HashMap::new(),
            txt: HashMap::new(),
            addr: HashMap::new(),
            nsec: HashMap::new(),
        }
    }

    pub(crate) fn all_ptr(&self) -> &HashMap<String, Vec<DnsRecordIntf>> {
        &self.ptr
    }

    /// Count all PTR records in the cache.
    pub(crate) fn ptr_count(&self) -> usize {
        self.ptr.values().map(|v| v.len()).sum()
    }

    pub(crate) fn srv_count(&self) -> usize {
        self.srv.values().map(|v| v.len()).sum()
    }

    pub(crate) fn txt_count(&self) -> usize {
        self.txt.values().map(|v| v.len()).sum()
    }

    pub(crate) fn addr_count(&self) -> usize {
        self.addr.values().map(|v| v.len()).sum()
    }

    pub(crate) fn nsec_count(&self) -> usize {
        self.nsec.values().map(|v| v.len()).sum()
    }

    /// Count the subtype PTR records (`<sub>._sub.<type>`) in the cache.
    pub(crate) fn subtype_count(&self) -> usize {
        self.ptr
            .iter()
            .filter(|(name, _)| split_sub_domain(name).1.is_some())
            .map(|(_, records)| records.len())
            .sum()
    }

    /// Returns the subtypes (`<sub>._sub.<ty_domain>`) that have a PTR record
    /// pointing to `instance` that does not expire soon.
    ///
    /// A goodbye is cached with TTL 1, so a withdrawn subtype is left out at once.
    pub(crate) fn live_subtypes(
        &self,
        primary_type: &str,
        instance: &str,
        now: Instant,
    ) -> HashSet<String> {
        self.ptr
            .iter()
            .filter(|(name, _)| matches!(split_sub_domain(name), (ty, Some(_subtype)) if ty == primary_type))
            .filter(|(_, records)| {
                records.iter().any(|r| {
                    !r.record.expires_soon(now)
                        && r.record
                            .any()
                            .downcast_ref::<DnsPointer>()
                            .is_some_and(|ptr| ptr.alias() == instance)
                })
            })
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Returns `(primary service type, instance)` for each subtype PTR record that
    /// has expired at `now` and was not a goodbye (TTL 1), unless another interface
    /// still has the same PTR record.
    ///
    /// Call this before [`evict_expired_services`](Self::evict_expired_services).
    /// A goodbye is reported when it is received, so it is left out here.
    pub(crate) fn expired_subtype_ptrs(&self, now: Instant) -> HashSet<(String, String)> {
        let mut expired = HashSet::new();
        for (name, records) in self.ptr.iter() {
            let (primary_type, Some(_)) = split_sub_domain(name) else {
                continue;
            };
            for r in records {
                let record = r.record.get_record();
                if !record.is_expired(now) || record.get_ttl() <= 1 {
                    continue;
                }
                if let Some(ptr) = r.record.any().downcast_ref::<DnsPointer>() {
                    let on_other_intf = records.iter().any(|other| {
                        !other.record.get_record().is_expired(now)
                            && ptr_alias(other) == Some(ptr.alias())
                    });
                    if !on_other_intf {
                        expired.insert((primary_type.to_string(), ptr.alias().to_string()));
                    }
                }
            }
        }
        expired
    }

    pub(crate) fn get_ptr(&self, ty_domain: &str) -> Option<&Vec<DnsRecordIntf>> {
        self.ptr.get(ty_domain)
    }

    /// Returns whether a PTR record from `name` to `instance` is cached for any
    /// interface and does not expire soon.
    pub(crate) fn has_live_ptr(&self, name: &str, instance: &str, now: Instant) -> bool {
        self.get_ptr(name).is_some_and(|records| {
            records
                .iter()
                .any(|r| !r.record.expires_soon(now) && ptr_alias(r) == Some(instance))
        })
    }

    pub(crate) fn get_srv(&self, fullname: &str) -> Option<&Vec<DnsRecordIntf>> {
        self.srv.get(fullname)
    }

    pub(crate) fn get_txt(&self, fullname: &str) -> Option<&Vec<DnsRecordIntf>> {
        self.txt.get(fullname)
    }

    pub(crate) fn get_addr(&self, hostname: &str) -> Option<&Vec<DnsRecordIntf>> {
        self.addr.get(&hostname.to_lowercase())
    }

    /// Returns the list of instances that has `host` as its hostname.
    pub(crate) fn get_instances_on_host(&self, host: &str) -> Vec<String> {
        self.srv
            .iter()
            .filter_map(|(instance, srv_list)| {
                if let Some(item) = srv_list.first() {
                    if let Some(dns_srv) = item.record.any().downcast_ref::<DnsSrv>() {
                        if dns_srv.host() == host {
                            return Some(instance.clone());
                        }
                    }
                }
                None
            })
            .collect()
    }

    /// Returns a hashmap of hostnames and their addresses for a given `host`.
    ///
    /// Note that the keys in the returned HashMap are the same hostname, with different cases
    /// of letters (e.g. "example.local.", "Example.local.", "EXAMPLE.local.").
    pub(crate) fn get_addresses_for_host(&self, host: &str) -> HashMap<String, HashSet<ScopedIp>> {
        let hostname_lower = host.to_lowercase();
        let mut result = HashMap::new();

        if let Some(records) = self.addr.get(&hostname_lower) {
            for record in records {
                if let Some(dns_addr) = record.record.any().downcast_ref::<DnsAddress>() {
                    let record_name = record.record.get_name().to_string();
                    let address = dns_addr.address();

                    // Use the entry API to insert or update the HashSet for the record_name
                    result
                        .entry(record_name)
                        .or_insert_with(HashSet::new)
                        .insert(address);
                }
            }
        }

        result
    }

    /// Returns a list of resource records (name, rr_type) that need to be queried in order to
    /// verify the `instance`.
    ///
    /// If `expire_at` is not None, the resource records' expire time will be updated.
    pub(crate) fn service_verify_queries(
        &mut self,
        instance: &str,
        expire_at: Option<Instant>,
    ) -> Vec<(String, RRType)> {
        let Some(srv_vec) = self.srv.get_mut(instance) else {
            return Vec::new();
        };

        let mut query_vec = vec![(instance.to_string(), RRType::SRV)];

        for srv in srv_vec {
            if let Some(new_expire) = expire_at {
                srv.record.set_expire_sooner(new_expire);
            }

            let Some(srv_record) = srv.record.any().downcast_ref::<DnsSrv>() else {
                continue;
            };

            // Will verify addresses for the hostname.
            // The same host can be in the SRV records of several interfaces.
            for rr_type in [RRType::A, RRType::AAAA] {
                let query = (srv_record.host().to_string(), rr_type);
                if !query_vec.contains(&query) {
                    query_vec.push(query);
                }
            }

            if let Some(new_expire) = expire_at {
                if let Some(addrs) = self.addr.get_mut(srv_record.host()) {
                    for addr in addrs {
                        addr.record.set_expire_sooner(new_expire);
                    }
                }
            }
        }

        query_vec
    }

    /// Update a DNSRecord TTL if already exists, otherwise insert a new record.
    ///
    /// Returns `None` if `incoming` is invalid / unrecognized, otherwise returns
    /// (a new record, true) or (existing record with TTL updated, false).
    ///
    /// Records are kept per interface. If `incoming` is new on `intf` but another
    /// interface already has the same record, it is added and returned with `false`,
    /// because listeners already know its content.
    ///
    /// If you need to add new timers for related records, push into `timers`.
    pub(crate) fn add_or_update(
        &mut self,
        intf: &MyIntf,
        incoming: DnsRecordBox,
        timers: &mut Vec<Instant>,
        is_for_us: bool,
    ) -> Option<(&DnsRecordIntf, bool)> {
        let entry_name = incoming.get_name().to_string();

        // Look up the existing records without creating an entry yet.
        let entry_name_lower = entry_name.to_lowercase();
        let empty_records = match incoming.get_type() {
            RRType::PTR => self.ptr.get(&entry_name),
            RRType::SRV => self.srv.get(&entry_name),
            RRType::TXT => self.txt.get(&entry_name),
            RRType::A | RRType::AAAA => self.addr.get(&entry_name_lower),
            RRType::NSEC => self.nsec.get(&entry_name),
            _ => return None,
        }
        .map_or(true, |records| records.is_empty());

        // No existing records for this name and type, and not for us.
        //
        // `is_for_us` is heuristic per message, not per record. We never grow the cache for
        // records nobody asked for, but always keep what's already there coherent.
        if empty_records && !is_for_us {
            trace!(
                "add_or_update: dropping new record not for us: {} (type {:?})",
                incoming.get_name(),
                incoming.get_type()
            );
            return None;
        }

        // We want to process this `incoming`. For convenience, repeats the lookup
        // above but doing `entry().or_default()` to create an empty Vec as needed.
        let record_vec = match incoming.get_type() {
            RRType::PTR => self.ptr.entry(entry_name).or_default(),
            RRType::SRV => self.srv.entry(entry_name).or_default(),
            RRType::TXT => self.txt.entry(entry_name).or_default(),
            RRType::A | RRType::AAAA => self.addr.entry(entry_name_lower).or_default(),
            RRType::NSEC => self.nsec.entry(entry_name).or_default(),
            _ => return None,
        };

        let src_intf = InterfaceId::from(intf);

        if incoming.get_cache_flush() {
            apply_cache_flush(&incoming, &src_intf, record_vec, timers);
        }

        // update TTL for existing record or create a new record.
        let (idx, updated) = match record_vec
            .iter_mut()
            .enumerate()
            .find(|(_idx, r)| r.src_intf == src_intf && r.record.matches(incoming.as_ref()))
        {
            Some((i, r)) => {
                // It is possible that this record was just updated in cache_flush
                // processing. That's okay. We can still reset here.
                r.record.reset_ttl(incoming.as_ref());
                (i, false)
            }
            None => {
                let now = Instant::now();
                let on_other_intf = record_vec
                    .iter()
                    .any(|r| !r.record.expires_soon(now) && r.record.matches(incoming.as_ref()));
                let new_record = DnsRecordIntf {
                    record: incoming,
                    src_intf,
                };
                if on_other_intf {
                    // Add it last: the first live record is the one reported to
                    // listeners, and that should not change here.
                    record_vec.push(new_record);
                    (record_vec.len() - 1, false)
                } else {
                    record_vec.insert(0, new_record); // A new record.
                    (0, true)
                }
            }
        };

        Some((record_vec.get(idx).unwrap(), updated))
    }

    /// Removes a record received on interface `if_index` from the cache if exists,
    /// otherwise no-op.
    ///
    /// Returns true if it was removed and no other interface has the same record.
    pub(crate) fn remove(&mut self, record: &DnsRecordBox, if_index: u32) -> bool {
        let mut found = false;
        let mut on_other_intf = false;
        let record_name = record.get_name();
        let record_vec = match record.get_type() {
            RRType::PTR => self.ptr.get_mut(record_name),
            RRType::SRV => self.srv.get_mut(record_name),
            RRType::TXT => self.txt.get_mut(record_name),
            RRType::A | RRType::AAAA => self.addr.get_mut(record_name),
            _ => return false,
        };
        if let Some(record_vec) = record_vec {
            record_vec.retain(|x| {
                if !x.record.matches(record.as_ref()) {
                    return true;
                }
                if x.src_intf.index == if_index {
                    found = true;
                    false
                } else {
                    on_other_intf = true;
                    true
                }
            });
        }
        found && !on_other_intf
    }

    /// Ages every cached record by `elapsed`, so that time the system spent
    /// asleep counts toward the records' TTLs.
    pub(crate) fn age_records(&mut self, elapsed: Duration) {
        let all_records = self
            .ptr
            .values_mut()
            .chain(self.srv.values_mut())
            .chain(self.txt.values_mut())
            .chain(self.addr.values_mut())
            .chain(self.nsec.values_mut())
            .flatten();
        for r in all_records {
            r.record.age_by(elapsed);
        }
    }

    /// Iterates all ADDR records and remove ones that expired.
    /// Returns the expired ones in a map of names and addresses.
    pub(crate) fn evict_expired_addr(
        &mut self,
        now: Instant,
    ) -> HashMap<String, HashSet<ScopedIp>> {
        let mut removed = HashMap::new();

        self.addr.retain(|_, records| {
            records.retain(|addr| {
                let expired = addr.record.get_record().is_expired(now);
                if expired {
                    if let Some(addr_record) = addr.record.any().downcast_ref::<DnsAddress>() {
                        trace!("evict expired ADDR: {:?}", addr_record);
                        removed
                            .entry(addr.record.get_name().to_string())
                            .or_insert_with(HashSet::new)
                            .insert(addr_record.address());
                    }
                }
                !expired
            });

            !records.is_empty()
        });

        removed
    }

    /// Evicts expired PTR and SRV, TXT records for each ty_domain in the cache.
    ///
    /// `removed_instances` in the result has the instances whose last PTR and/or last
    /// SRV record has expired, i.e. no interface has one anymore.
    ///
    /// `modified_instances` has the instances whose SRV or TXT record in use has
    /// expired, and a different one, e.g. from another interface, is now in use.
    pub(crate) fn evict_expired_services(&mut self, now: Instant) -> RemovalResult {
        let mut removed_instances = HashMap::new();
        let mut modified_instances = HashSet::new();
        let mut srv_removed = HashSet::new();

        // Check all ty_domain in the cache by following all PTR records, regardless
        // if the ty_domain is actively queried or not.
        for (ty_domain, ptr_records) in self.ptr.iter_mut() {
            for ptr in ptr_records.iter() {
                if let Some(instance_name) = ptr_alias(ptr) {
                    // evict expired SRV records of this instance
                    if let Some(srv_records) = self.srv.get_mut(instance_name) {
                        if evict_expired_records(srv_records, now) {
                            modified_instances.insert(instance_name.to_string());
                        }

                        if srv_records.is_empty() {
                            debug!("expired SRV for {}: {:?}", ty_domain, instance_name);
                            srv_removed.insert(instance_name.to_string());

                            // don't keep empty value for this key.
                            self.srv.remove(instance_name);
                        }
                    }

                    // An instance with subtypes is listed under several PTR names.
                    if srv_removed.contains(instance_name) {
                        removed_instances
                            .entry(ty_domain.to_string())
                            .or_insert_with(HashSet::new)
                            .insert(instance_name.to_string());
                    }

                    // evict expired TXT records of this instance
                    if let Some(txt_records) = self.txt.get_mut(instance_name) {
                        if evict_expired_records(txt_records, now) {
                            modified_instances.insert(instance_name.to_string());
                        }
                    }
                }
            }

            // evict expired PTR records
            let mut expired_instances = HashSet::new();
            ptr_records.retain(|x| {
                let expired = x.record.get_record().is_expired(now);
                if expired {
                    if let Some(instance_name) = ptr_alias(x) {
                        trace!("expired PTR: domain:{ty_domain} record: {:?}", x.record);
                        expired_instances.insert(instance_name.to_string());
                    }
                }
                !expired
            });

            // An instance is still there if another interface has its PTR.
            if !expired_instances.is_empty() {
                for instance_name in ptr_records.iter().filter_map(ptr_alias) {
                    expired_instances.remove(instance_name);
                }
            }
            if !expired_instances.is_empty() {
                removed_instances
                    .entry(ty_domain.to_string())
                    .or_insert_with(HashSet::new)
                    .extend(expired_instances);
            }
        }

        // Remove PTR names that have no records left. Otherwise the cache keeps a key
        // for every name it has ever seen, which would grow without bound.
        self.ptr.retain(|_, records| !records.is_empty());

        // Without any SRV record left, the instance is removed, not modified.
        modified_instances.retain(|instance| self.srv.contains_key(instance));

        RemovalResult {
            removed_instances,
            modified_instances,
        }
    }

    /// Removes all records of a service type: PTR, SRV, TXT records and any ADDR records
    /// that are not referenced by any SRV record.
    pub(crate) fn remove_service_type(&mut self, ty_domain: &str) {
        let Some(ptr_records) = self.ptr.get_mut(ty_domain) else {
            return;
        };

        let mut hosts = HashSet::new();

        for ptr in ptr_records.iter() {
            if let Some(dns_ptr) = ptr.record.any().downcast_ref::<DnsPointer>() {
                let instance_name = dns_ptr.alias();

                // collect all hostnames from SRV records of this instance
                if let Some(srv_records) = self.srv.get_mut(instance_name) {
                    for srv in srv_records.iter() {
                        if let Some(dns_srv) = srv.record.any().downcast_ref::<DnsSrv>() {
                            hosts.insert(dns_srv.host().to_lowercase());
                        }
                    }
                }

                // remove all SRV records of this instance
                self.srv.remove(instance_name);

                // remove all TXT records of this instance
                self.txt.remove(instance_name);
            }
        }

        self.ptr.remove(ty_domain);

        // Check all hostnames in `hosts`: for each hostname, check if any SRV record
        // has `hostname` as its host. If no such SRV, remove the ADDR records of this hostname.
        for host in hosts {
            let mut has_srv = false;
            for srv_records in self.srv.values() {
                for srv in srv_records.iter() {
                    if let Some(dns_srv) = srv.record.any().downcast_ref::<DnsSrv>() {
                        if dns_srv.host().to_lowercase() == host {
                            has_srv = true;
                            break;
                        }
                    }
                }
                if has_srv {
                    break;
                }
            }

            if !has_srv {
                self.addr.remove(&host);
            }
        }
    }

    /// Checks refresh due for PTR records of `ty_domain`.
    /// Returns all updated refresh time.
    pub(crate) fn refresh_due_ptr(&mut self, ty_domain: &str) -> HashSet<Instant> {
        let now = Instant::now();

        // Check all PTR records for this ty_domain.
        self.ptr
            .get_mut(ty_domain)
            .into_iter()
            .flatten()
            .filter_map(|record| record.record.updated_refresh_time(now))
            .collect()
    }

    /// Returns a tuple of:
    /// 1. the map of instance names together with RRType(s) that are due for refresh
    ///    its SRV or TXT records.
    /// 2. the set of new timers that are due for refresh.
    pub(crate) fn refresh_due_srv_txt(
        &mut self,
        ty_domain: &str,
    ) -> (HashMap<String, Vec<RRType>>, HashSet<Instant>) {
        let now = Instant::now();

        let instances: Vec<_> = self
            .ptr
            .get(ty_domain)
            .into_iter()
            .flatten()
            .filter(|record| !record.record.get_record().is_expired(now))
            .filter_map(|record| {
                record
                    .record
                    .any()
                    .downcast_ref::<DnsPointer>()
                    .map(|ptr| ptr.alias())
            })
            .collect();

        let mut refresh_due: HashMap<String, Vec<RRType>> = HashMap::new();
        let mut new_timers = HashSet::new();
        for instance in instances {
            // Check SRV records.
            let refresh_timers: HashSet<Instant> = self
                .srv
                .get_mut(instance)
                .into_iter()
                .flatten()
                .filter_map(|record| record.record.updated_refresh_time(now))
                .collect();

            if !refresh_timers.is_empty() {
                refresh_due
                    .entry(instance.to_string())
                    .and_modify(|v| v.push(RRType::SRV))
                    .or_insert(vec![RRType::SRV]);
                new_timers.extend(refresh_timers);
            }

            // Check TXT records.
            let refresh_timers: HashSet<Instant> = self
                .txt
                .get_mut(instance)
                .into_iter()
                .flatten()
                .filter_map(|record| record.record.updated_refresh_time(now))
                .collect();

            if !refresh_timers.is_empty() {
                refresh_due
                    .entry(instance.to_string())
                    .and_modify(|v| v.push(RRType::TXT))
                    .or_insert(vec![RRType::TXT]);
                new_timers.extend(refresh_timers);
            }
        }

        (refresh_due, new_timers)
    }

    /// Returns the set of `host`, where refreshing the A / AAAA records is due
    /// for a `ty_domain`.
    pub(crate) fn refresh_due_hosts(
        &mut self,
        ty_domain: &str,
    ) -> (HashSet<String>, HashSet<Instant>) {
        let now = Instant::now();

        let instances: Vec<_> = self
            .ptr
            .get(ty_domain)
            .into_iter()
            .flatten()
            .filter(|record| !record.record.get_record().is_expired(now))
            .filter_map(|record| {
                record
                    .record
                    .any()
                    .downcast_ref::<DnsPointer>()
                    .map(|ptr| ptr.alias())
            })
            .collect();

        // Collect hostnames we have browsers for by SRV records.
        let mut hostnames_browsed = HashSet::new();
        for instance in instances {
            let hosts: HashSet<String> = self
                .srv
                .get(instance)
                .into_iter()
                .flatten()
                .filter_map(|record| {
                    record
                        .record
                        .any()
                        .downcast_ref::<DnsSrv>()
                        .map(|srv| srv.host().to_string())
                })
                .collect();

            hostnames_browsed.extend(hosts);
        }
        let mut refresh_due = HashSet::new();
        let mut new_timers = HashSet::new();
        for hostname in hostnames_browsed {
            let refresh_timers: HashSet<Instant> = self
                .addr
                .get_mut(&hostname.to_lowercase())
                .into_iter()
                .flatten()
                .filter_map(|record| record.record.updated_refresh_time(now))
                .collect();

            if !refresh_timers.is_empty() {
                refresh_due.insert(hostname);
                new_timers.extend(refresh_timers);
            }
        }
        (refresh_due, new_timers)
    }

    /// Returns the set of A/AAAA records that are due for refresh for a `hostname`.
    ///
    /// For these records, their refresh time will be updated so that they will not refresh again.
    pub(crate) fn refresh_due_hostname_resolutions(
        &mut self,
        hostname: &str,
    ) -> HashSet<(String, ScopedIp)> {
        let now = Instant::now();

        self.addr
            .get_mut(hostname)
            .into_iter()
            .flatten()
            .filter_map(|record| {
                let rec = record.record.get_record_mut();
                if rec.is_expired(now) || !rec.refresh_due(now) {
                    return None;
                }
                rec.refresh_no_more();

                Some((
                    hostname.to_owned(),
                    record
                        .record
                        .any()
                        .downcast_ref::<DnsAddress>()
                        .unwrap()
                        .address(),
                ))
            })
            .collect()
    }

    /// Returns a list of Known Answer for a given question of `name` with `qtype`,
    /// to be sent on `intf`. The timestamp `now` is passed in to check TTL.
    ///
    /// Reference:  RFC 6762 section 7.1
    pub(crate) fn get_known_answers<'a>(
        &'a self,
        name: &str,
        qtype: RRType,
        intf: &InterfaceId,
        now: Instant,
    ) -> Vec<&'a DnsRecordIntf> {
        let records_opt = match qtype {
            RRType::PTR => self.get_ptr(name),
            RRType::SRV => self.get_srv(name),
            RRType::A | RRType::AAAA => self.get_addr(name),
            RRType::TXT => self.get_txt(name),
            _ => None,
        };

        let records = match records_opt {
            Some(items) => items,
            None => return Vec::new(),
        };

        // From RFC 6762 section 7.1:
        // ..Generally, this applies only to Shared records, not Unique records,..
        //
        // ..a Multicast DNS querier SHOULD NOT include
        // records in the Known-Answer list whose remaining TTL is less than
        // half of their original TTL.
        records
            .iter()
            .filter(|r| {
                r.src_intf == *intf
                    && !r.record.get_record().is_unique()
                    && !r.record.get_record().halflife_passed(now)
            })
            .collect()
    }

    /// Removes cached address records on a disabled interface, filtered by IP version.
    /// Use `IpType::V4` for A records only, `IpType::V6` for AAAA only,
    /// or `IpType::V4 | IpType::V6` for both.
    pub(crate) fn remove_addrs_on_disabled_intf(
        &mut self,
        disabled_if_index: u32,
        ip_type: IpType,
    ) {
        for (host, records) in self.addr.iter_mut() {
            records.retain(|record| {
                let Some(dns_addr) = record.record.any().downcast_ref::<DnsAddress>() else {
                    return false; // invalid address record.
                };

                // Remove the record if it is on this interface and matches the IP version filter.
                if dns_addr.interface_id.index == disabled_if_index {
                    let rr_type = dns_addr.record.entry.ty;
                    let version_matches = (rr_type == RRType::A && ip_type.contains(IpType::V4))
                        || (rr_type == RRType::AAAA && ip_type.contains(IpType::V6));
                    if version_matches {
                        debug!(
                            "removing ADDR on disabled intf: {:?} host {host}",
                            dns_addr.interface_id.name
                        );
                        return false;
                    }
                }
                true
            });
        }
    }

    /// Removes all records that were received on `intf_id`.
    ///
    /// `removed_instances` in the result has, for each ty_domain, the instances whose
    /// last PTR record was on `intf_id`, i.e. no other interface has one.
    ///
    /// `modified_instances` has the other instances that lost SRV or TXT records on
    /// `intf_id`, or whose host lost address records there.
    pub(crate) fn remove_records_on_intf(&mut self, intf_id: InterfaceId) -> RemovalResult {
        let mut removed_instances = HashMap::new();
        let mut modified_instances = HashSet::new();

        self.ptr.iter_mut().for_each(|(name, records)| {
            let mut instances_on_intf: HashSet<String> = HashSet::new();

            // Remove PTR records on `intf_id` and collect their instance names.
            records.retain(|r| {
                if r.src_intf == intf_id {
                    if let Some(dns_ptr) = r.record.any().downcast_ref::<DnsPointer>() {
                        trace!("removing PTR on intf {:?}: {:?}", intf_id, dns_ptr);
                        instances_on_intf.insert(dns_ptr.alias().to_string());
                    }
                    false
                } else {
                    true
                }
            });

            for instance in instances_on_intf {
                // if no more record for this instance on any intf, we shall fully remove it.
                if !records.iter().any(|r| {
                    if let Some(dns_ptr) = r.record.any().downcast_ref::<DnsPointer>() {
                        dns_ptr.alias() == instance
                    } else {
                        false
                    }
                }) {
                    removed_instances
                        .entry(name.to_string())
                        .or_insert_with(HashSet::new)
                        .insert(instance);
                }
            }
        });

        // Remove any PTR entry that no longer has records.
        self.ptr.retain(|_, records| !records.is_empty());

        // Clean up SRV and TXT records for fully removed instances.
        let all_removed: HashSet<&String> = removed_instances.values().flatten().collect();
        self.srv
            .retain(|instance, _| !all_removed.contains(instance));
        self.txt
            .retain(|instance, _| !all_removed.contains(instance));

        // Filter remaining SRV/TXT by intf_id
        self.srv.iter_mut().for_each(|(instance, records)| {
            let before = records.len();
            records.retain(|r| r.src_intf != intf_id);
            if records.len() != before {
                modified_instances.insert(instance.clone());
            }
        });
        self.srv.retain(|_, records| !records.is_empty());

        self.txt.iter_mut().for_each(|(instance, records)| {
            let before = records.len();
            records.retain(|r| r.src_intf != intf_id);
            if records.len() != before {
                modified_instances.insert(instance.clone());
            }
        });
        self.txt.retain(|_, records| !records.is_empty());

        // For ADDR records, track which hostnames lost records.
        let mut affected_hosts = HashSet::new();
        self.addr.iter_mut().for_each(|(host, records)| {
            let before = records.len();
            records.retain(|r| r.src_intf != intf_id);
            if records.len() != before {
                // These hosts are in lower case.
                affected_hosts.insert(host.clone());
            }
        });
        self.addr.retain(|_, records| !records.is_empty());

        // Map affected hosts back to instances via SRV hostname lookup.
        if !affected_hosts.is_empty() {
            for (instance, srv_records) in self.srv.iter() {
                for srv in srv_records {
                    if let Some(dns_srv) = srv.record.any().downcast_ref::<DnsSrv>() {
                        if affected_hosts.contains(&dns_srv.host().to_lowercase())
                            && !modified_instances.contains(instance)
                        {
                            modified_instances.insert(instance.clone());
                        }
                    }
                }
            }
        }

        self.nsec.values_mut().for_each(|records| {
            records.retain(|r| r.src_intf != intf_id);
        });
        self.nsec.retain(|_, records| !records.is_empty());

        RemovalResult {
            removed_instances,
            modified_instances,
        }
    }
}

/// Returns the instance name that a PTR record points to, or `None` if `r` is not a
/// PTR record.
fn ptr_alias(r: &DnsRecordIntf) -> Option<&str> {
    r.record
        .any()
        .downcast_ref::<DnsPointer>()
        .map(|ptr| ptr.alias())
}

/// Evicts expired records in `records`, which all have the same name and type.
///
/// The first live record is the one in use. Returns true if the one in use has
/// expired and the next one has different content.
fn evict_expired_records(records: &mut Vec<DnsRecordIntf>, now: Instant) -> bool {
    let changed = records
        .iter()
        .position(|r| !r.record.expires_soon(now))
        .is_some_and(|next| {
            records[..next].iter().any(|r| {
                r.record.get_record().is_expired(now)
                    && !r.record.matches(records[next].record.as_ref())
            })
        });
    records.retain(|r| !r.record.get_record().is_expired(now));
    changed
}

/// When a record has the cache flush bit set, we need to update the expire time of
/// existing records of the same type and class per RFC 6762 Section 10.2.
///
/// Only the records received on `src_intf`, the interface of `incoming`, are flushed.
/// On another link, the same name can belong to another host (RFC 6762 section 14).
fn apply_cache_flush(
    incoming: &DnsRecordBox,
    src_intf: &InterfaceId,
    existing_records: &mut [DnsRecordIntf],
    timers: &mut Vec<Instant>,
) {
    let now = Instant::now();
    let class = incoming.get_class();
    let rtype = incoming.get_type();

    existing_records.iter_mut().for_each(|r| {
        // When cache flush is asked, we set expire date to 1 second in the future if:
        // - The record was received on the same interface
        // - The record has the same rclass
        // - The record was created more than 1 second ago.
        // - The record expire is more than 1 second away.
        // Ref: RFC 6762 Section 10.2
        //
        // Note: when the updated record actually expires, it will trigger events properly.
        let should_flush = r.src_intf == *src_intf
            && class == r.record.get_class()
            && rtype == r.record.get_type()
            && now > r.record.get_created() + Duration::from_millis(1000)
            && r.record.get_expire() > now + Duration::from_millis(1000);

        if should_flush {
            trace!("FLUSH one record: {:?}", r.record);
            let new_expire = now + Duration::from_millis(1000);
            r.record.set_expire(new_expire);

            // Add a timer so the run loop will handle this expire.
            timers.push(new_expire);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        dns_parser::{
            DnsAddress, DnsPointer, DnsRecordExt, DnsSrv, DnsTxt, RRType, CLASS_CACHE_FLUSH,
            CLASS_IN,
        },
        service_info::MyIntf,
        MAX_PKT_DEFAULT,
    };
    use std::collections::HashSet;
    use std::net::IpAddr;

    fn make_intf(name: &str, index: u32) -> MyIntf {
        MyIntf {
            name: name.to_string(),
            index,
            addrs: HashSet::new(),
            max_packet_size_v4: MAX_PKT_DEFAULT,
            max_packet_size_v6: MAX_PKT_DEFAULT,
        }
    }

    /// Two interfaces discover the same service instance. All record types are
    /// stored per name (ty_domain / instance / hostname) as the map key, with a
    /// separate Vec entry for each interface.
    ///
    /// Setup: PTR, SRV, TXT come from intf_b. ADDR exists on both intf_a and
    /// intf_b (different IPs). Removing intf_a should leave PTR/SRV/TXT intact
    /// but remove addr_a, producing a `modified_instances` entry.
    #[test]
    fn test_modified_instance_when_intf_removed() {
        let ty_domain = "_http._tcp.local.";
        let instance = "my-svc._http._tcp.local.";
        let host = "myhost.local.";
        let addr_a: IpAddr = "192.168.1.1".parse().unwrap();
        let addr_b: IpAddr = "192.168.2.1".parse().unwrap();

        let intf_a = make_intf("en0", 1);
        let intf_b = make_intf("en1", 2);

        let mut cache = DnsCache::new();
        let mut timers = Vec::new();

        macro_rules! add {
            ($intf:expr, $record:expr) => {
                cache.add_or_update(&$intf, $record.boxed(), &mut timers, true)
            };
        }

        // PTR, SRV, TXT from intf_b only — these survive when intf_a is removed.
        add!(
            intf_b,
            DnsPointer::new(ty_domain, RRType::PTR, CLASS_IN, 4500, instance.to_string())
        );
        add!(
            intf_b,
            DnsSrv::new(instance, CLASS_IN, 4500, 0, 0, 80, host.to_string())
        );
        add!(intf_b, DnsTxt::new(instance, CLASS_IN, 4500, vec![]));

        // ADDR: each interface contributes its own address (interface is part of identity).
        let intf_a_id = InterfaceId {
            name: "en0".to_string(),
            index: 1,
        };
        let intf_b_id = InterfaceId {
            name: "en1".to_string(),
            index: 2,
        };
        add!(
            intf_a,
            DnsAddress::new(host, RRType::A, CLASS_IN, 4500, addr_a, intf_a_id.clone())
        );
        add!(
            intf_b,
            DnsAddress::new(host, RRType::A, CLASS_IN, 4500, addr_b, intf_b_id)
        );

        // Remove interface A.
        let result = cache.remove_records_on_intf(intf_a_id);

        // PTR still exists via intf_b — instance is not fully removed.
        assert!(
            result.removed_instances.is_empty(),
            "expected no removed instances, got {:?}",
            result.removed_instances
        );

        // addr_a was removed, so the instance is in modified_instances.
        assert!(
            result.modified_instances.contains(instance),
            "expected {instance} in modified_instances, got {:?}",
            result.modified_instances
        );

        // Only addr_b remains in the cache.
        let addrs = cache.get_addresses_for_host(host);
        let all_ips: HashSet<IpAddr> = addrs
            .values()
            .flatten()
            .map(|scoped| scoped.to_ip_addr())
            .collect();
        assert_eq!(all_ips, HashSet::from([addr_b]));
    }

    /// A response record that is not for us (no querier) and has no existing
    /// cache entry must be dropped *without* leaving an empty `Vec` behind in
    /// the cache map. Otherwise the cache grows by one entry per distinct name
    /// seen on the network, driven by other hosts' unsolicited traffic.
    #[test]
    fn test_not_for_us_record_leaves_no_empty_entry() {
        let ty_domain = "_other._tcp.local.";
        let instance = "someone-else._other._tcp.local.";
        let host = "otherhost.local.";
        let addr: IpAddr = "192.168.1.9".parse().unwrap();

        let intf = make_intf("en0", 1);
        let intf_id = InterfaceId {
            name: "en0".to_string(),
            index: 1,
        };

        let mut cache = DnsCache::new();
        let mut timers = Vec::new();

        // Feed PTR / SRV / TXT / ADDR records with `is_for_us = false` and no
        // pre-existing entries. Each must be dropped.
        macro_rules! add_not_for_us {
            ($record:expr) => {{
                let result = cache.add_or_update(&intf, $record.boxed(), &mut timers, false);
                assert!(
                    result.is_none(),
                    "a not-for-us record should be dropped, got {:?}",
                    result.map(|(r, _)| r.record.get_name().to_string())
                );
            }};
        }

        add_not_for_us!(DnsPointer::new(
            ty_domain,
            RRType::PTR,
            CLASS_IN,
            4500,
            instance.to_string()
        ));
        add_not_for_us!(DnsSrv::new(
            instance,
            CLASS_IN,
            4500,
            0,
            0,
            80,
            host.to_string()
        ));
        add_not_for_us!(DnsTxt::new(instance, CLASS_IN, 4500, vec![]));
        add_not_for_us!(DnsAddress::new(
            host,
            RRType::A,
            CLASS_IN,
            4500,
            addr,
            intf_id
        ));

        // None of these should have created an entry (empty or otherwise).
        assert!(
            cache.ptr.is_empty(),
            "ptr map leaked: {:?}",
            cache.ptr.keys()
        );
        assert!(
            cache.srv.is_empty(),
            "srv map leaked: {:?}",
            cache.srv.keys()
        );
        assert!(
            cache.txt.is_empty(),
            "txt map leaked: {:?}",
            cache.txt.keys()
        );
        assert!(
            cache.addr.is_empty(),
            "addr map leaked: {:?}",
            cache.addr.keys()
        );
    }

    /// Aging the cache by how long the system slept expires the records whose
    /// TTL ran out during the sleep, and keeps the rest with their remaining
    /// lifetime.
    #[test]
    fn test_age_records_expires_records_that_ran_out_during_sleep() {
        let ty_domain = "_http._tcp.local.";
        let instance = "my-svc._http._tcp.local.";
        let host = "myhost.local.";
        let intf = make_intf("en0", 1);

        let mut cache = DnsCache::new();
        let mut timers = Vec::new();
        cache.add_or_update(
            &intf,
            DnsPointer::new(ty_domain, RRType::PTR, CLASS_IN, 4500, instance.to_string()).boxed(),
            &mut timers,
            true,
        );
        cache.add_or_update(
            &intf,
            DnsSrv::new(instance, CLASS_IN, 30, 0, 0, 80, host.to_string()).boxed(),
            &mut timers,
            true,
        );
        assert!(cache
            .evict_expired_services(Instant::now())
            .removed_instances
            .is_empty());

        let ptr = &cache.get_ptr(ty_domain).unwrap()[0].record;
        let (ptr_expire, ptr_refresh) = (ptr.get_expire(), ptr.get_record().get_refresh_time());

        // Longer than the SRV TTL, shorter than the PTR TTL.
        let slept = Duration::from_secs(60);
        cache.age_records(slept);

        let expired = cache.evict_expired_services(Instant::now());
        assert!(
            expired.removed_instances[ty_domain].contains(instance),
            "the SRV record ran out during the sleep"
        );

        let ptr = &cache.get_ptr(ty_domain).unwrap()[0].record;
        assert_eq!(ptr.get_expire(), ptr_expire - slept);
        assert_eq!(ptr.get_record().get_refresh_time(), ptr_refresh - slept);
    }

    /// Some devices (e.g. Google Cast) publish a new subtype name every so often
    /// and let the old ones expire. Once a subtype PTR expires, its entry must
    /// be gone from the cache, not left behind as an empty `Vec`.
    #[test]
    fn test_expired_subtype_ptr_leaves_no_empty_entry() {
        let ty_domain = "_googlecast._tcp.local.";
        let sub_a = "_A._sub._googlecast._tcp.local.";
        let sub_b = "_B._sub._googlecast._tcp.local.";
        let instance = "cast._googlecast._tcp.local.";
        let intf = make_intf("en0", 1);

        let mut cache = DnsCache::new();
        let mut timers = Vec::new();
        cache.add_or_update(
            &intf,
            DnsPointer::new(ty_domain, RRType::PTR, CLASS_IN, 4500, instance.to_string()).boxed(),
            &mut timers,
            true,
        );
        for sub in [sub_a, sub_b] {
            cache.add_or_update(
                &intf,
                DnsPointer::new(sub, RRType::PTR, CLASS_IN, 120, instance.to_string()).boxed(),
                &mut timers,
                true,
            );
        }
        assert_eq!(cache.subtype_count(), 2);

        // Longer than the subtype PTR TTL, shorter than the service type PTR TTL.
        cache.age_records(Duration::from_secs(200));
        cache.evict_expired_services(Instant::now());

        assert!(cache.get_ptr(sub_a).is_none());
        assert!(cache.get_ptr(sub_b).is_none());
        assert_eq!(cache.subtype_count(), 0);
        assert_eq!(
            cache.all_ptr().len(),
            1,
            "only the service type PTR is left"
        );
        assert_eq!(cache.get_ptr(ty_domain).unwrap().len(), 1);
    }

    const TY_DOMAIN: &str = "_http._tcp.local.";
    const INSTANCE: &str = "my-svc._http._tcp.local.";
    const UNIQUE: u16 = CLASS_IN | CLASS_CACHE_FLUSH;

    fn ptr_for(ty_domain: &str, ttl: u32) -> DnsRecordBox {
        DnsPointer::new(ty_domain, RRType::PTR, CLASS_IN, ttl, INSTANCE.to_string()).boxed()
    }

    fn ptr(ttl: u32) -> DnsRecordBox {
        ptr_for(TY_DOMAIN, ttl)
    }

    fn srv(port: u16, ttl: u32) -> DnsRecordBox {
        DnsSrv::new(INSTANCE, UNIQUE, ttl, 0, 0, port, "h.local.".to_string()).boxed()
    }

    fn txt(ttl: u32) -> DnsRecordBox {
        DnsTxt::new(INSTANCE, UNIQUE, ttl, vec![0]).boxed()
    }

    /// Adds `record` as received on `intf`, and returns whether it is reported as new.
    fn add(cache: &mut DnsCache, intf: &MyIntf, record: DnsRecordBox) -> bool {
        cache
            .add_or_update(intf, record, &mut Vec::new(), true)
            .unwrap()
            .1
    }

    /// Returns (interface index, port) of each cached SRV record of `INSTANCE`.
    fn cached_srv(cache: &DnsCache) -> Vec<(u32, u16)> {
        cache
            .get_srv(INSTANCE)
            .into_iter()
            .flatten()
            .map(|r| {
                let srv = r.record.any().downcast_ref::<DnsSrv>().unwrap();
                (r.src_intf.index, srv.port())
            })
            .collect()
    }

    /// The same record received on two interfaces is kept for each of them, and is
    /// reported as new only once.
    #[test]
    fn test_records_kept_per_interface() {
        let (intf_a, intf_b) = (make_intf("en0", 1), make_intf("en1", 2));
        let mut cache = DnsCache::new();

        for record in [|| ptr(4500), || srv(80, 120), || txt(4500)] {
            assert!(add(&mut cache, &intf_a, record()));
            assert!(!add(&mut cache, &intf_b, record()));
            // A repeat refreshes the existing entry.
            assert!(!add(&mut cache, &intf_a, record()));
        }

        assert_eq!(cache.ptr_count(), 2);
        assert_eq!(cache.srv_count(), 2);
        assert_eq!(cache.txt_count(), 2);
    }

    /// Another interface getting a record that is already known does not change
    /// which record is in use, i.e. the first one.
    #[test]
    fn test_known_record_on_new_interface_is_added_last() {
        let intfs = [
            make_intf("en0", 1),
            make_intf("en1", 2),
            make_intf("en2", 3),
        ];
        let mut cache = DnsCache::new();
        assert!(add(&mut cache, &intfs[0], srv(80, 120)));
        assert!(add(&mut cache, &intfs[1], srv(81, 120)));
        assert!(!add(&mut cache, &intfs[2], srv(80, 120)));
        assert_eq!(cached_srv(&cache), vec![(2, 81), (1, 80), (3, 80)]);
    }

    /// A cache flush only affects records received on the same interface.
    #[test]
    fn test_cache_flush_stays_on_its_interface() {
        let (intf_a, intf_b) = (make_intf("en0", 1), make_intf("en1", 2));
        let mut cache = DnsCache::new();
        add(&mut cache, &intf_a, ptr(4500));
        add(&mut cache, &intf_a, srv(80, 120));
        add(&mut cache, &intf_b, srv(80, 120));

        // Cache flush spares records received within the last second.
        cache.age_records(Duration::from_secs(2));
        add(&mut cache, &intf_a, srv(81, 120));
        cache.age_records(Duration::from_secs(2));

        let result = cache.evict_expired_services(Instant::now());
        assert_eq!(cached_srv(&cache), vec![(1, 81), (2, 80)]);
        assert!(result.removed_instances.is_empty());
        // The new record was in use already.
        assert!(result.modified_instances.is_empty());
    }

    /// An instance is removed only when its last PTR is gone.
    #[test]
    fn test_goodbye_on_one_interface_keeps_instance() {
        let (intf_a, intf_b) = (make_intf("en0", 1), make_intf("en1", 2));
        let mut cache = DnsCache::new();
        for intf in [&intf_a, &intf_b] {
            add(&mut cache, intf, ptr(4500));
            add(&mut cache, intf, srv(80, 4500));
        }

        // A goodbye is cached with TTL 1.
        add(&mut cache, &intf_a, ptr(1));
        add(&mut cache, &intf_a, srv(80, 1));
        cache.age_records(Duration::from_secs(2));
        let result = cache.evict_expired_services(Instant::now());
        assert!(result.removed_instances.is_empty());
        // The SRV record of the other interface has the same content.
        assert!(result.modified_instances.is_empty());
        assert_eq!(cached_srv(&cache), vec![(2, 80)]);

        add(&mut cache, &intf_b, ptr(1));
        cache.age_records(Duration::from_secs(2));
        let result = cache.evict_expired_services(Instant::now());
        assert!(result.removed_instances[TY_DOMAIN].contains(INSTANCE));
    }

    /// When an instance's SRV record expires, it is reported as removed under its
    /// service type and every subtype PTR name that points to it.
    #[test]
    fn test_expired_srv_removes_instance_under_all_subtypes() {
        let intf = make_intf("en0", 1);
        let subtypes = [
            "_a._sub._http._tcp.local.",
            "_b._sub._http._tcp.local.",
            "_c._sub._http._tcp.local.",
            "_d._sub._http._tcp.local.",
        ];
        let mut cache = DnsCache::new();
        add(&mut cache, &intf, ptr(4500));
        for sub in subtypes {
            add(&mut cache, &intf, ptr_for(sub, 4500));
        }
        add(&mut cache, &intf, srv(80, 10));

        cache.age_records(Duration::from_secs(20));
        let result = cache.evict_expired_services(Instant::now());

        for name in std::iter::once(TY_DOMAIN).chain(subtypes) {
            assert!(
                result
                    .removed_instances
                    .get(name)
                    .is_some_and(|instances| instances.contains(INSTANCE)),
                "expected {INSTANCE} in removed_instances for {name}, got {:?}",
                result.removed_instances
            );
        }
    }

    /// When the SRV record in use expires and another interface has a different one,
    /// the instance is modified.
    #[test]
    fn test_expired_srv_in_use_modifies_instance() {
        let (intf_a, intf_b) = (make_intf("en0", 1), make_intf("en1", 2));
        let mut cache = DnsCache::new();
        for (intf, port) in [(&intf_a, 80), (&intf_b, 81)] {
            add(&mut cache, intf, ptr(4500));
            add(&mut cache, intf, srv(port, 4500));
        }
        assert_eq!(cached_srv(&cache), vec![(2, 81), (1, 80)]);

        add(&mut cache, &intf_b, srv(81, 1));
        cache.age_records(Duration::from_secs(2));
        let result = cache.evict_expired_services(Instant::now());
        assert!(result.removed_instances.is_empty());
        assert!(result.modified_instances.contains(INSTANCE));
        assert_eq!(cached_srv(&cache), vec![(1, 80)]);
    }

    /// Removing the interface that received the records first keeps the instance if
    /// another interface received them too.
    #[test]
    fn test_instance_survives_removal_of_one_interface() {
        let (intf_a, intf_b) = (make_intf("en0", 1), make_intf("en1", 2));
        let mut cache = DnsCache::new();
        for intf in [&intf_a, &intf_b] {
            add(&mut cache, intf, ptr(4500));
            add(&mut cache, intf, srv(80, 120));
            add(&mut cache, intf, txt(4500));
        }

        let result = cache.remove_records_on_intf(InterfaceId::from(&intf_a));
        assert!(result.removed_instances.is_empty());
        assert_eq!(cache.ptr_count(), 1);
        assert_eq!(cached_srv(&cache), vec![(2, 80)]);
        assert_eq!(cache.txt_count(), 1);

        let result = cache.remove_records_on_intf(InterfaceId::from(&intf_b));
        assert!(result.removed_instances[TY_DOMAIN].contains(INSTANCE));
    }

    /// A PTR is a known answer only on the interfaces it was received on, and only
    /// until the copy of that interface is past its half-life.
    #[test]
    fn test_known_answers_with_two_interfaces() {
        let (intf_a, intf_b) = (make_intf("en0", 1), make_intf("en1", 2));
        let mut cache = DnsCache::new();
        // The number of known answers on each interface.
        let counts = |cache: &DnsCache| {
            let count = |intf: &MyIntf| {
                cache
                    .get_known_answers(
                        TY_DOMAIN,
                        RRType::PTR,
                        &InterfaceId::from(intf),
                        Instant::now(),
                    )
                    .len()
            };
            (count(&intf_a), count(&intf_b))
        };

        add(&mut cache, &intf_a, ptr(4500));
        assert_eq!(counts(&cache), (1, 0));

        add(&mut cache, &intf_b, ptr(4500));
        assert_eq!(counts(&cache), (1, 1));

        cache.age_records(Duration::from_secs(3000));
        add(&mut cache, &intf_b, ptr(4500));
        assert_eq!(counts(&cache), (0, 1));

        add(&mut cache, &intf_a, ptr(4500));
        assert_eq!(counts(&cache), (1, 1));
    }
}
