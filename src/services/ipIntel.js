const config = require('../config');
const net = require('node:net');
const dns = require('node:dns').promises;

const CACHE_TTL_MS = 12 * 60 * 60 * 1000;
const cache = new Map();

function isPublicIp(ip) {
  const version = net.isIP(ip);
  if (!version) return false;
  if (version === 4) {
    const octets = ip.split('.').map(Number);
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 192 && b === 0) return false;
    if (a === 198 && (b === 18 || b === 19)) return false;
    if (a === 203 && b === 0 && octets[2] === 113) return false;
    return true;
  }
  const normalized = ip.toLowerCase();
  if (normalized === '::' || normalized === '::1') return false;
  if (normalized.startsWith('fc') || normalized.startsWith('fd') || normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) return false;
  if (normalized.startsWith('2001:db8:') || normalized.startsWith('ff')) return false;
  if (normalized.startsWith('::ffff:')) {
    const mapped = normalized.slice(7);
    return net.isIP(mapped) === 4 ? isPublicIp(mapped) : false;
  }
  return true;
}

function blank(ip) {
  return {
    available: false,
    ip,
    source: [],
    hostname: null,
    network: { asn: null, name: null, isp: null, domain: null, type: null, userType: null, route: null, registry: null, cidr: null, rangeStart: null, rangeEnd: null, parentHandle: null, port43: null, registrationDate: null, lastChanged: null },
    location: { city: null, district: null, districtCode: null, districtGeoNameId: null, region: null, regionCode: null, regionGeoNameId: null, country: null, countryGeoNameId: null, countryCode: null, continent: null, continentCode: null, continentGeoNameId: null, latitude: null, longitude: null, accuracyRadius: null, postalCode: null, timezone: null, dmaCode: null, geonameId: null, lastChanged: null, capital: null, flag: null, dialCode: null, isInEu: null, currency: null, timezoneAbbr: null, timezoneOffset: null, timezoneUtc: null, isDst: null, currentTime: null },
    company: { name: null, domain: null, type: null, abuseEmail: null, abusePhone: null, mobileCarrier: null },
    privacy: { anonymous: null, anonymousProvider: null, vpn: null, proxy: null, tor: null, relay: null, residentialProxy: null, hosting: null, mobile: null, satellite: null, anycast: null, knownPublicPlace: null, threatLevel: null, connectionCategory: null, riskScore: null },
    rdap: { handle: null, name: null, type: null, status: [], entities: [], notices: [], remarks: [] },
    metadata: { providers: [], lastUpdated: new Date().toISOString(), fieldsAvailable: [], errors: [], note: 'La información de IP es aproximada y depende de las bases de datos consultadas.' },
  };
}
function first(...values) { return values.find((value) => value !== undefined && value !== null && value !== '') ?? null; }
function numeric(value) { if (value === null || value === undefined || value === '') return null; const number = Number(value); return Number.isFinite(number) ? number : null; }

function normalizeIpInfoCore(data, ip) {
  const result = blank(ip);
  const geo = data.geo || {};
  const asInfo = (data.as && typeof data.as === 'object') ? data.as : ((data.asn && typeof data.asn === 'object') ? data.asn : {});
  const company = data.company || {};
  const privacy = data.privacy || data.is_anonymous || {};
  const anonymous = data.anonymous || {};
  const mobile = data.mobile || {};
  result.available = true;
  result.source = ['IPinfo Core'];
  result.hostname = first(data.hostname, data.reverse);
  result.network = {
    asn: first(asInfo.asn, data.asn && typeof data.asn === 'string' ? data.asn : null),
    name: first(asInfo.name, data.as_name, company.name, data.org),
    isp: first(company.name, asInfo.name, data.org),
    domain: first(asInfo.domain, data.as_domain, company.domain),
    type: first(asInfo.type, company.type),
    route: first(asInfo.route, data.route),
    registry: first(asInfo.registry, data.registry),
    lastChanged: first(asInfo.last_changed),
  };
  result.location = {
    city: first(geo.city, data.city), district: first(geo.district, data.district),
    region: first(geo.region, data.region), regionCode: first(geo.region_code, data.region_code),
    country: first(geo.country, data.country), countryCode: first(geo.country_code, data.country_code, data.country),
    continent: first(geo.continent, data.continent), continentCode: first(geo.continent_code, data.continent_code),
    latitude: numeric(first(geo.latitude, data.latitude, typeof data.loc === 'string' ? data.loc.split(',')[0] : null)),
    longitude: numeric(first(geo.longitude, data.longitude, typeof data.loc === 'string' ? data.loc.split(',')[1] : null)),
    accuracyRadius: numeric(first(geo.accuracy_radius, data.accuracy_radius)),
    postalCode: first(geo.postal_code, data.postal), timezone: first(geo.timezone, data.timezone),
    dmaCode: first(geo.dma_code, data.dma_code), geonameId: first(geo.geoname_id, data.geoname_id),
    lastChanged: first(geo.last_changed), accuracyRadius: numeric(first(geo.radius, geo.accuracy_radius)),
  };
  result.company = { name: first(company.name, asInfo.name, data.org), domain: first(company.domain, asInfo.domain), type: first(company.type, asInfo.type), abuseEmail: first(data.abuse?.email, company.abuse_email), mobileCarrier: first(mobile.name, mobile.carrier) };
  result.privacy = {
    anonymous: first(data.is_anonymous, privacy.is_anonymous), anonymousProvider: first(anonymous.name),
    vpn: first(anonymous.is_vpn, privacy.vpn, data.is_vpn), proxy: first(anonymous.is_proxy, privacy.proxy, data.is_proxy),
    tor: first(anonymous.is_tor, privacy.tor, data.is_tor), relay: first(anonymous.is_relay, privacy.relay),
    residentialProxy: first(anonymous.is_res_proxy, privacy.residential_proxy), hosting: first(data.is_hosting, privacy.hosting),
    mobile: first(data.is_mobile, privacy.mobile), satellite: first(data.is_satellite, privacy.satellite),
    anycast: first(data.is_anycast, data.anycast, privacy.anycast), knownPublicPlace: first(data.is_place, privacy.known_public_place),
    threatLevel: first(data.threat_level, privacy.threat_level),
  };
  return result;
}

function normalizeIpInfoLite(data, ip) {
  const result = blank(ip);
  result.available = true;
  result.source = ['IPinfo Lite'];
  result.network = { ...result.network, asn: data.asn || null, name: data.as_name || null, isp: data.as_name || null, domain: data.as_domain || null };
  result.location = { ...result.location, country: data.country_name || null, countryCode: data.country_code || data.country || null, continent: data.continent_name || null, continentCode: data.continent_code || null };
  result.company = { ...result.company, name: data.as_name || null, domain: data.as_domain || null };
  return result;
}

function normalizeIpInfoLegacy(data, ip) {
  const result = blank(ip);
  const loc = typeof data.loc === 'string' ? data.loc.split(',').map(Number) : [];
  const orgMatch = typeof data.org === 'string' ? data.org.match(/^(AS\d+)\s*(.*)$/i) : null;
  const asn = data.asn && typeof data.asn === 'object' ? data.asn : {};
  result.available = true;
  result.source = ['IPinfo Legacy'];
  result.hostname = first(data.hostname, data.reverse);
  result.network = {
    ...result.network,
    asn: first(orgMatch?.[1], asn.asn),
    name: first(orgMatch?.[2], data.org, asn.name),
    isp: first(data.isp, orgMatch?.[2], data.org),
    domain: first(asn.domain, data.as_domain),
    type: first(asn.type), route: first(asn.route), registry: first(asn.registry),
  };
  result.location = {
    ...result.location, city: data.city || null, region: data.region || null,
    country: data.country_name || null, countryCode: data.country || null,
    latitude: loc.length === 2 ? numeric(loc[0]) : null,
    longitude: loc.length === 2 ? numeric(loc[1]) : null,
    postalCode: data.postal || null, timezone: data.timezone || null,
  };
  result.company = { ...result.company, name: first(orgMatch?.[2], data.org), domain: first(asn.domain, data.as_domain), type: asn.type || null };
  result.privacy = {
    ...result.privacy, anonymous: first(data.is_anonymous), vpn: first(data.privacy?.vpn), proxy: first(data.privacy?.proxy),
    tor: first(data.privacy?.tor), relay: first(data.privacy?.relay), hosting: first(data.is_hosting, data.privacy?.hosting),
    mobile: first(data.is_mobile), satellite: first(data.is_satellite), anycast: first(data.is_anycast, data.anycast),
  };
  return result;
}

function normalizeIpWho(data, ip) {
  const geo = data.geoLocation || {};
  const connection = data.connection || {};
  const timezone = data.timezone || {};
  const security = data.security || {};
  const result = blank(ip);
  result.available = true;
  result.source = ['IPWho'];
  result.network = {
    asn: connection.asn_number ? `AS${connection.asn_number}` : null,
    name: first(connection.asn_org, connection.org, connection.isp),
    isp: connection.isp || null,
    domain: connection.domain || null,
    type: connection.connection_type || null,
    route: connection.route || null,
    registry: connection.registry || null,
  };
  result.location = {
    city: geo.city || null, district: geo.district || null, region: geo.region || null, regionCode: geo.regionCode || null,
    country: geo.country || null, countryCode: geo.countryCode || null,
    continent: geo.continent || null, continentCode: geo.continentCode || null,
    latitude: numeric(geo.latitude), longitude: numeric(geo.longitude),
    accuracyRadius: numeric(geo.accuracy_radius), postalCode: geo.postal_Code || geo.postalCode || null,
    timezone: timezone.time_zone || null, timezoneAbbr: timezone.abbr || null,
    timezoneOffset: numeric(timezone.offset), isDst: typeof timezone.is_dst === 'boolean' ? timezone.is_dst : null,
    currentTime: timezone.current_time || null, timezoneUtc: timezone.utc || null, capital: geo.capital || null,
    flag: data.flag?.flag_Icon || null, dialCode: geo.dial_code || null,
    isInEu: typeof geo.is_in_eu === 'boolean' ? geo.is_in_eu : null,
    currency: data.currency ? [data.currency.code, data.currency.name].filter(Boolean).join(' · ') : null,
  };
  result.company = { name: first(connection.org, connection.asn_org, connection.isp), domain: connection.domain || null, type: connection.connection_type || null, abuseEmail: data.abuse?.email || null };
  result.privacy = {
    ...result.privacy, vpn: first(security.isVpn), proxy: first(security.isProxy), tor: first(security.isTor),
    anonymous: first(security.isAnonymous), hosting: first(security.isHosting), mobile: first(security.isMobile),
    satellite: first(security.isSatellite), anycast: first(security.isAnycast), threatLevel: first(security.isThreat),
  };
  result.metadata.providers.push({ name: 'IPWho', dataAvailable: true });
  return result;
}

function normalizeIpInfoPublic(data, ip) {
  const loc = typeof data.loc === 'string' ? data.loc.split(',').map(Number) : [];
  const result = blank(ip);
  result.available = true;
  result.source = ['IP Info public'];
  result.hostname = first(data.hostname, data.reverse);
  result.network = {
    asn: data.asn ? `AS${String(data.asn).replace(/^AS/i, '')}` : null,
    name: data.as_name || null,
    isp: data.isp || null,
    domain: data.as_domain || null,
    type: data.connection_type || null,
    userType: data.user_type || null,
  };
  result.location = {
    city: data.city || null,
    district: data.district || null,
    districtCode: data.district_code || null,
    districtGeoNameId: data.district_geoname_id || null,
    region: data.region || null,
    regionCode: data.region_code || null,
    regionGeoNameId: data.region_geoname_id || null,
    country: data.country_name || data.country || null,
    countryCode: data.country || null,
    countryGeoNameId: data.country_geoname_id || null,
    continent: data.continent_name || data.continent || null,
    continentCode: data.continent || null,
    continentGeoNameId: data.continent_geoname_id || null,
    latitude: numeric(data.latitude ?? loc[0]),
    longitude: numeric(data.longitude ?? loc[1]),
    postalCode: data.postal || null,
    timezone: data.timezone || null,
    isInEu: typeof data.is_eu === 'boolean' ? data.is_eu : null,
    geonameId: data.city_geoname_id || null,
  };
  result.company = {
    name: first(data.org, data.as_name),
    domain: data.as_domain || null,
    type: data.connection_type || data.user_type || null,
  };
  result.privacy.anycast = typeof data.is_anycast === 'boolean' ? data.is_anycast : null;
  result.privacy.connectionCategory = first(data.connection_type, data.user_type);
  result.metadata.providers.push({ name: 'IP Info public', dataAvailable: true });
  return result;
}

function rdapVcard(entity) {
  const rows = Array.isArray(entity?.vcardArray?.[1]) ? entity.vcardArray[1] : [];
  const fields = {};
  for (const row of rows) {
    if (!Array.isArray(row) || row.length < 4) continue;
    const key = String(row[0]).toLowerCase();
    const value = Array.isArray(row[3]) ? row[3].filter(Boolean).join(' ') : row[3];
    if (value && !fields[key]) fields[key] = String(value);
  }
  return fields;
}

function normalizeRdap(data, ip) {
  const result = blank(ip);
  const entities = (data.entities || []).map((entity) => {
    const vcard = rdapVcard(entity);
    const roles = Array.isArray(entity.roles) ? entity.roles : [];
    return {
      handle: entity.handle || null,
      roles,
      name: vcard.fn || vcard.org || null,
      organization: vcard.org || null,
      email: vcard.email || null,
      phone: vcard.tel || null,
      country: vcard.adr || null,
    };
  });
  const abuse = entities.find((entity) => entity.roles.includes('abuse'));
  const cidr = Array.isArray(data.cidr0_cidrs) && data.cidr0_cidrs.length
    ? data.cidr0_cidrs.map((item) => item.v4prefix ? `${item.v4prefix}/${item.length}` : `${item.v6prefix}/${item.length}`).join(', ')
    : null;
  const events = Array.isArray(data.events) ? data.events : [];
  const eventDate = (action) => events.find((event) => event.eventAction === action)?.eventDate || null;
  result.available = true;
  result.source = ['RDAP'];
  result.network = {
    ...result.network,
    name: data.name || data.handle || null,
    type: data.type || null,
    registry: data.port43 || data.rdapConformance?.join(', ') || null,
    cidr,
    rangeStart: data.startAddress || null,
    rangeEnd: data.endAddress || null,
    parentHandle: data.parentHandle || null,
    port43: data.port43 || null,
    registrationDate: eventDate('registration'),
    lastChanged: eventDate('last changed'),
  };
  result.location.country = data.country || null;
  result.location.countryCode = data.country || null;
  result.company = {
    ...result.company,
    name: data.name || result.company.name,
    abuseEmail: abuse?.email || null,
    abusePhone: abuse?.phone || null,
  };
  result.rdap = {
    handle: data.handle || null,
    name: data.name || null,
    type: data.type || null,
    status: Array.isArray(data.status) ? data.status : [],
    entities,
    notices: (data.notices || []).map((item) => ({ title: item.title || null, description: (item.description || []).join(' ') })),
    remarks: (data.remarks || []).map((item) => ({ title: item.title || null, description: (item.description || []).join(' ') })),
  };
  result.metadata.providers.push({ name: 'RDAP', dataAvailable: true });
  return result;
}

async function lookupRdap(ip) {
  const data = await safeFetchJson(`https://rdap.org/ip/${encodeURIComponent(ip)}`, 9000);
  return normalizeRdap(data, ip);
}

function mergeInto(target, incoming) {
  for (const group of ['network', 'location', 'company', 'privacy']) {
    // Never mix geography from providers that disagree on the country (e.g. ASN vs. geo location).
    if (group === 'location' && target.location.countryCode && incoming.location?.countryCode
      && String(target.location.countryCode).toUpperCase() !== String(incoming.location.countryCode).toUpperCase()) continue;
    for (const [key, value] of Object.entries(incoming[group] || {})) {
      if ((target[group][key] === null || target[group][key] === undefined || target[group][key] === '') && value !== null && value !== undefined && value !== '') {
        target[group][key] = value;
      }
    }
  }
  if (!target.hostname && incoming.hostname) target.hostname = incoming.hostname;
  if (incoming.rdap && incoming.rdap.handle) {
    target.rdap = { ...target.rdap, ...incoming.rdap };
  }
  if (incoming.radar) target.radar = incoming.radar;
  if (incoming.available) target.available = true;
  target.source = [...new Set([...(target.source || []), ...(incoming.source || [])])];
  return target;
}

async function safeFetchJson(url, timeoutMs = 8000) {
  const response = await fetch(url, { signal: AbortSignal.timeout(timeoutMs), headers: { Accept: 'application/json' } });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.error?.message || payload.message || `Proveedor de IP respondió HTTP ${response.status}.`);
  return payload;
}

async function lookupIpInfo(ip) {
  if (config.ipInfoToken) {
    const url = `https://api.ipinfo.io/lookup/${encodeURIComponent(ip)}?token=${encodeURIComponent(config.ipInfoToken)}`;
    try {
      const core = await safeFetchJson(url);
      return normalizeIpInfoCore(core, ip);
    } catch (error) {
      const liteUrl = `https://api.ipinfo.io/lite/${encodeURIComponent(ip)}?token=${encodeURIComponent(config.ipInfoToken)}`;
      try { return normalizeIpInfoLite(await safeFetchJson(liteUrl), ip); }
      catch { throw error; }
    }
  }
  const legacy = await safeFetchJson(`https://ipinfo.io/${encodeURIComponent(ip)}/json`);
  if (legacy.bogon) throw new Error('La dirección IP está reservada y no tiene geolocalización pública.');
  return normalizeIpInfoLegacy(legacy, ip);
}

async function lookupIpInfoPublic(ip) {
  if (!config.ipPublicLookupEnabled) return null;
  const payload = await safeFetchJson(`https://ip-info.com/json?ip=${encodeURIComponent(ip)}`, 9000);
  if (payload.error) throw new Error(payload.message || 'IP Info public no devolvió datos.');
  return normalizeIpInfoPublic(payload, ip);
}

async function lookupIpWho(ip) {
  if (!config.ipWhoApiKey) return null;
  const url = `https://api.ipwho.org/ip/${encodeURIComponent(ip)}?apiKey=${encodeURIComponent(config.ipWhoApiKey)}`;
  const payload = await safeFetchJson(url);
  if (payload.success === false || !payload.data) throw new Error(payload.message || 'IPWho no devolvió datos.');
  return normalizeIpWho(payload.data, ip);
}

async function reverseLookup(ip) {
  let timer;
  try {
    const names = await Promise.race([
      dns.reverse(ip),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('timeout')), 2500); }),
    ]);
    return names?.[0] || null;
  } catch { return null; }
  finally { if (timer) clearTimeout(timer); }
}

// Cloudflare Radar: Cloudflare's own view of the IP's ASN and location, plus ASN profile.
async function lookupRadar(ip) {
  const cf = require('./cloudflare');
  const entity = await cf.getRadarIp(ip);
  if (!entity) return null;
  const asnInfo = entity.asn ? await cf.getRadarAsn(entity.asn).catch(() => null) : null;
  const result = blank(ip);
  result.available = true;
  result.source = ['Cloudflare Radar'];
  result.network = { ...result.network, asn: entity.asn ? `AS${entity.asn}` : null, name: first(entity.asnName, asnInfo?.name), isp: first(asnInfo?.aka, entity.asnOrgName), registry: asnInfo?.source || null };
  result.location = { ...result.location, country: entity.locationName || null, countryCode: entity.location || null };
  result.company = { ...result.company, name: first(asnInfo?.aka, entity.asnOrgName), domain: asnInfo?.website ? String(asnInfo.website).replace(/^https?:\/\//, '').replace(/\/.*$/, '') : null };
  result.radar = {
    asn: entity.asn || null,
    asnName: entity.asnName || null,
    asnOrgName: entity.asnOrgName || null,
    asnCountry: entity.asnLocation || null,
    website: asnInfo?.website || null,
    estimatedUsers: asnInfo?.estimatedUsers ?? null,
    related: (asnInfo?.related || []).slice(0, 6).map((item) => ({ asn: item.asn, name: item.aka || item.name, estimatedUsers: item.estimatedUsers ?? null })),
    url: entity.asn ? `https://radar.cloudflare.com/as${entity.asn}` : null,
  };
  return result;
}

// Lightweight geo lookup for the globe (bulk). Uses the same cache as full profiles.
const geoCache = new Map();
async function lookupGeo(ip) {
  if (!isPublicIp(ip)) return null;
  const full = cache.get(ip);
  if (full && Date.now() - full.at < CACHE_TTL_MS) return pickGeo(full.value);
  const cached = geoCache.get(ip);
  if (cached && Date.now() - cached.at < CACHE_TTL_MS) return cached.value;
  let normalized = null;
  try { normalized = config.ipInfoToken ? await lookupIpInfo(ip) : (config.ipPublicLookupEnabled ? await lookupIpInfoPublic(ip) : await lookupIpInfo(ip)); }
  catch { normalized = await lookupIpInfo(ip).catch(() => null); }
  const value = normalized ? pickGeo(normalized) : null;
  geoCache.set(ip, { at: Date.now(), value });
  return value;
}
function pickGeo(data) {
  const l = data.location || {};
  if (l.latitude == null || l.longitude == null) return null;
  return { lat: l.latitude, lon: l.longitude, city: l.city, region: l.region, country: l.country, countryCode: l.countryCode, accuracyRadius: l.accuracyRadius, asnName: data.network?.name || null, source: (data.source || [])[0] || null };
}

async function lookupIp(ip) {
  if (!isPublicIp(ip)) return { ...blank(ip), reason: 'La IP es privada, reservada o no es una dirección pública geolocalizable.' };
  const cached = cache.get(ip);
  if (cached && Date.now() - cached.at < CACHE_TTL_MS) return cached.value;

  const jobs = await Promise.allSettled([lookupIpWho(ip), lookupIpInfo(ip), lookupIpInfoPublic(ip), lookupRadar(ip), lookupRdap(ip)]);
  const successful = jobs.filter((entry) => entry.status === 'fulfilled' && entry.value).map((entry) => entry.value);
  if (!successful.length) {
    const errors = jobs.filter((entry) => entry.status === 'rejected').map((entry) => entry.reason?.message).filter(Boolean);
    return { ...blank(ip), reason: errors.join(' | ') || 'No hay un proveedor de inteligencia IP configurado.', metadata: { ...blank(ip).metadata, providers: [], errors } };
  }

  const result = blank(ip);
  // Paid IPWho/IPinfo, public IP Info and RDAP are merged without overwriting populated fields.
  for (const item of successful) mergeInto(result, item);
  result.source = successful.flatMap((item) => item.source || []);
  result.metadata.providers = successful.map((item) => ({ name: item.source?.[0] || 'Proveedor IP', dataAvailable: item.available }));
  result.metadata.errors = jobs.filter((entry) => entry.status === 'rejected').map((entry) => entry.reason?.message).filter(Boolean);
  if (!result.hostname) result.hostname = await reverseLookup(ip);
  // Threat feeds are matched locally; AbuseIPDB is queried only when a key is configured.
  const feeds = require('./threatFeeds');
  await feeds.ensureFresh().catch(() => {});
  const feedHit = feeds.check(ip);
  result.threat = { ...feedHit, abuseIpDb: await feeds.abuseIpDb(ip).catch((error) => ({ error: error.message })) };
  if (feedHit.torExit !== null) { result.privacy.tor = feedHit.torExit || result.privacy.tor || false; result.source.push('Tor exit list'); }
  if (feedHit.spamhausDrop !== null) result.source.push('Spamhaus DROP');
  if (result.threat.abuseIpDb && !result.threat.abuseIpDb.error) result.source.push('AbuseIPDB');
  result.metadata.lastUpdated = new Date().toISOString();
  result.metadata.note = 'Los campos se combinan desde IPinfo, IPWho, IP Info public, Cloudflare Radar y RDAP cuando responden, y se cruzan con Tor Project y Spamhaus DROP. Las señales de VPN/proxy requieren datasets específicos de un proveedor.';
  result.metadata.fieldsAvailable = Object.entries({ ...result.network, ...result.location, ...result.company, ...result.privacy })
    .filter(([, value]) => value !== null && value !== undefined && value !== '')
    .map(([field]) => field);
  cache.set(ip, { at: Date.now(), value: result });
  return result;
}

module.exports = { lookupIp, lookupGeo, isPublicIp };
