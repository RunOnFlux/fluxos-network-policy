#!/usr/bin/env node
'use strict';

// Shape-checks every policy document. A malformed document is rejected by every node on the
// network, and for enterprisenodes.json that means no owner can install on any enterprise
// node — so it must never merge.
//
// The checks mirror the validators in FluxOS's policyStore. Keep them in step: a document this
// script accepts but a node rejects would be silently ignored by the whole fleet.

const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const orgclasses = require('./orgclasses');
const overrides = require('./overrides');
const orgclassOverrides = require('./orgclass-overrides');
const blocklist = require('./blocklist');
const unpaidAllowances = require('./unpaidallowances');
const teamHolds = require('./teamholds');

const ROOT = path.join(__dirname, '..');

// How long before a submitter range's `expires` validate.js starts naming it.
const SUBMITTER_RENEW_DAYS = 35;

// A structurally valid but truncated generation must not publish: every node would
// take it and silently under-resolve, discovered only from an absence of updates.
// The real table holds ~2M rows, ~250 countries, ~100k orgs and ~2.5k regions;
// these floors are far below any legitimate build and far above any broken one.
const FLOORS = {
  rows: 1500000, countries: 150, orgs: 50000, regions: 1000,
};

const MAX_IPV4 = 4294967295;

function isStringArray(value) {
  return Array.isArray(value) && value.every((entry) => typeof entry === 'string');
}

function isNodeOwnerMap(value) {
  const isPlainObject = typeof value === 'object' && value !== null && !Array.isArray(value);
  if (!isPlainObject) return false;
  return Object.values(value).every(
    (owners) => Array.isArray(owners) && owners.every((owner) => typeof owner === 'string'),
  );
}

// App name prefixes, compared against a lowercased app name. Anything outside [a-z0-9] could
// never match a name the games hub mints, so it is a typo that would sit silently inert.
function isAppNamePrefixArray(value) {
  return Array.isArray(value) && value.every((entry) => typeof entry === 'string' && /^[a-z0-9]+$/.test(entry));
}

const DOCUMENTS = [
  { file: 'blockedrepositories.json', check: isStringArray, shape: 'an array of strings' },
  { file: 'vettedrepositories.json', check: isStringArray, shape: 'an array of strings' },
  { file: 'tamperingblockednodes.json', check: isStringArray, shape: 'an array of strings' },
  { file: 'enterprisenodes.json', check: isNodeOwnerMap, shape: 'an object of pubkey -> array of owner strings' },
  { file: 'cputhrottleexempt.json', check: isAppNamePrefixArray, shape: 'an array of lowercase alphanumeric app name prefixes' },
];

const problems = [];

DOCUMENTS.forEach(({ file, check, shape }) => {
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(path.join(ROOT, file), 'utf8'));
  } catch (error) {
    problems.push(`${file}: not readable as JSON — ${error.message}`);
    return;
  }

  if (!check(parsed)) {
    problems.push(`${file}: must be ${shape}`);
    return;
  }

  // Duplicates are harmless to a node but always a mistake, and they hide the case where someone
  // meant to edit an entry and added a second one instead.
  const entries = Array.isArray(parsed) ? parsed : Object.keys(parsed);
  const duplicates = entries.filter((entry, index) => entries.indexOf(entry) !== index);
  if (duplicates.length) {
    problems.push(`${file}: duplicate entries — ${[...new Set(duplicates)].join(', ')}`);
  }

  // Whitespace at the edges never matches anything, because nodes compare against a parsed image
  // reference. An entry with a stray space is silently inert, which is the worst way to fail.
  const padded = entries.filter((entry) => entry !== entry.trim());
  if (padded.length) {
    problems.push(`${file}: entries with leading/trailing whitespace — ${padded.map((e) => JSON.stringify(e)).join(', ')}`);
  }

  console.log(`${file}: ok (${entries.length} ${Array.isArray(parsed) ? 'entries' : 'nodes'})`);
});

// iplocation.bin.gz is generated (scripts/build-iplocation.js), not hand-edited, but the same
// contract holds: a malformed artifact would be rejected by every node's reader, which then keeps
// the table it already had. These checks mirror the reader-validation section of
// GEO_TABLE_BASELINE_FORMAT.md and FluxOS's ipLocationTable — keep them in step.
//
// Format 2: gzipped `FLXGEO` + version + u32 header length + header JSON + u32 row count +
// rows of five unsigned LEB128 varints (gap, len, org + 1, cc + 1, region + 1).
(() => {
  const file = 'iplocation.bin.gz';
  let buffer;
  try {
    buffer = zlib.gunzipSync(fs.readFileSync(path.join(ROOT, file)));
  } catch (error) {
    problems.push(`${file}: not readable as gzip — ${error.message}`);
    return;
  }

  if (buffer.length < 15 || buffer.subarray(0, 6).toString('latin1') !== 'FLXGEO') {
    problems.push(`${file}: not a FLXGEO container`);
    return;
  }
  if (buffer[6] !== 2) {
    problems.push(`${file}: unsupported format ${buffer[6]}`);
    return;
  }

  const headerLength = buffer.readUInt32LE(7);
  if (11 + headerLength + 4 > buffer.length) {
    problems.push(`${file}: header length ${headerLength} runs past the end of the artifact`);
    return;
  }
  let header;
  try {
    header = JSON.parse(buffer.subarray(11, 11 + headerLength).toString('utf8'));
  } catch (error) {
    problems.push(`${file}: header is not valid JSON — ${error.message}`);
    return;
  }
  if (!isStringArray(header.countries) || !isStringArray(header.orgs) || !isStringArray(header.regions)
    || typeof header.continents !== 'object' || header.continents === null || Array.isArray(header.continents)
    || typeof header.generated !== 'string' || typeof header.sources !== 'object' || header.sources === null) {
    problems.push(`${file}: missing or malformed header sections`);
    return;
  }

  const badCountry = header.countries.find((cc) => !/^[A-Z]{2}$/.test(cc));
  if (badCountry) problems.push(`${file}: invalid country code ${JSON.stringify(badCountry)}`);
  const badRegion = header.regions.find((region) => !/^[A-Z]{2}-[A-Z0-9]{1,3}$/.test(region));
  if (badRegion) problems.push(`${file}: invalid region code ${JSON.stringify(badRegion)}`);
  const badOrg = header.orgs.find((org) => !/^[0-9a-f]{12}$/.test(org));
  if (badOrg) problems.push(`${file}: invalid organisation token ${JSON.stringify(badOrg)}`);
  const badContinent = Object.entries(header.continents)
    .find(([cc, continent]) => !header.countries.includes(cc) || !/^(AF|AN|AS|EU|NA|OC|SA)$/.test(continent));
  if (badContinent) problems.push(`${file}: invalid continents entry ${JSON.stringify(badContinent)}`);

  // The region-name vocabulary is optional because its absence degrades safely:
  // a node without it answers a named region at country granularity, the same
  // place an unresolvable name lands. Present, it must be well formed -
  // a key naming a country the artifact does not carry could never resolve, and
  // a value that is not a region code would resolve to nothing.
  if (header.regionNames !== undefined) {
    if (typeof header.regionNames !== 'object' || header.regionNames === null || Array.isArray(header.regionNames)) {
      problems.push(`${file}: header regionNames is not an object`);
    } else {
      const carried = new Set(header.countries);
      const badEntry = Object.entries(header.regionNames).find(([key, code]) => {
        const [cc, ...rest] = key.split('|');
        return !carried.has(cc) || rest.join('|').length === 0
          || typeof code !== 'string' || !/^[A-Z]{2}-[A-Z0-9]{1,3}$/.test(code)
          || code.slice(0, 2) !== cc;
      });
      if (badEntry) problems.push(`${file}: invalid regionNames entry ${JSON.stringify(badEntry)}`);
    }
  }

  // The organisation classes are optional for the same reason: an organisation
  // absent from the map has no verdict, and nothing enforces without one, so a
  // build carrying none costs enforcement rather than misdirecting it. Present,
  // every key must name an organisation the artifact actually carries - a verdict
  // about one it does not could never be looked up - and every value must be a
  // class code the reader knows.
  if (header.orgClasses !== undefined) {
    if (typeof header.orgClasses !== 'object' || header.orgClasses === null || Array.isArray(header.orgClasses)) {
      problems.push(`${file}: header orgClasses is not an object`);
    } else {
      const carriedOrgs = new Set(header.orgs);
      const codes = new Set(Object.values(orgclasses.CLASS_CODES));
      const badClass = Object.entries(header.orgClasses)
        .find(([token, code]) => !carriedOrgs.has(token) || !codes.has(code));
      if (badClass) problems.push(`${file}: invalid orgClasses entry ${JSON.stringify(badClass)}`);
    }
  }

  // Index identity is positional: a duplicate would make two indices name the same domain and
  // silently merge or split fault domains on every node.
  ['countries', 'orgs', 'regions'].forEach((section) => {
    if (new Set(header[section]).size !== header[section].length) {
      problems.push(`${file}: duplicate entries in header ${section}`);
    }
  });

  if (header.countries.length < FLOORS.countries) problems.push(`${file}: only ${header.countries.length} countries — truncated generation`);
  if (header.orgs.length < FLOORS.orgs) problems.push(`${file}: only ${header.orgs.length} orgs — truncated generation`);
  if (header.regions.length < FLOORS.regions) problems.push(`${file}: only ${header.regions.length} regions — truncated generation`);

  const rowCount = buffer.readUInt32LE(11 + headerLength);
  let cursor = 15 + headerLength;
  const readVarint = () => {
    let value = 0;
    let scale = 1;
    for (;;) {
      if (cursor >= buffer.length) throw new Error('varint runs past the end of the artifact');
      const byte = buffer[cursor];
      cursor += 1;
      value += (byte & 0x7f) * scale;
      if ((byte & 0x80) === 0) return value;
      scale *= 128;
      if (scale > 2 ** 35) throw new Error('varint too long');
    }
  };

  let previousEnd = -1;
  try {
    for (let i = 0; i < rowCount; i += 1) {
      // Rows are sorted and non-overlapping by construction: start is derived from the previous
      // end plus a gap that cannot be negative. Only the upper bound needs checking.
      const start = previousEnd + 1 + readVarint();
      const end = start + readVarint();
      const org = readVarint();
      const cc = readVarint();
      const region = readVarint();
      if (end > MAX_IPV4) throw new Error(`row ${i} ends past the IPv4 space`);
      if (org > header.orgs.length) throw new Error(`row ${i} organisation index ${org - 1} out of range`);
      if (cc > header.countries.length) throw new Error(`row ${i} country index ${cc - 1} out of range`);
      if (region > header.regions.length) throw new Error(`row ${i} region index ${region - 1} out of range`);
      previousEnd = end;
    }
    if (cursor !== buffer.length) {
      throw new Error(`${buffer.length - cursor} bytes after the last of ${rowCount} rows`);
    }
  } catch (error) {
    problems.push(`${file}: ${error.message}`);
    return;
  }

  if (rowCount < FLOORS.rows) problems.push(`${file}: only ${rowCount} rows — truncated or empty generation`);

  const classCount = Object.keys(header.orgClasses ?? {}).length;
  console.log(`${file}: ok (${rowCount} rows, ${header.countries.length} countries, ${header.orgs.length} orgs, ${header.regions.length} regions, ${classCount} classified, generated ${header.generated})`);
})();

// data/orgclasses.json - the reviewed ledger of which organisations run access
// networks and which sell hosting. Checked here as well as in the build so a
// malformed entry is a red PR check rather than a build that stops after the
// expensive sources have already been pulled.
(function checkOrgClasses() {
  const file = 'data/orgclasses.json';
  const full = path.join(ROOT, file);
  if (!fs.existsSync(full)) {
    console.log(`${file}: absent (no organisation is classified, which enforces nothing)`);
    return;
  }
  let ledger;
  try {
    ledger = JSON.parse(fs.readFileSync(full, 'utf8'));
  } catch (error) {
    problems.push(`${file}: not readable as JSON - ${error.message}`);
    return;
  }
  const entries = Object.entries(ledger.entries ?? {});
  const entryProblems = entries.flatMap(([token, entry]) => orgclasses.entryProblems(token, entry));
  if (entryProblems.length) {
    entryProblems.forEach((problem) => problems.push(`${file}: ${problem}`));
    return;
  }
  const tally = entries.reduce((acc, [, entry]) => {
    acc[entry.class] = (acc[entry.class] ?? 0) + 1;
    return acc;
  }, {});
  const overridden = entries.filter(([, entry]) => entry.override === true).length;
  console.log(`${file}: ok (${entries.length} entries - ${orgclasses.CLASSES.map((c) => `${tally[c] ?? 0} ${c}`).join(', ')}`
    + `${overridden ? `; ${overridden} hand-entered` : ''})`);
})();

// data/orgclass-overrides.json - the hand-entered class corrections. A wrong
// class is the input to draining a node's apps and DOSing it, and unlike a wrong
// country there is nothing node-side that declines it, so the entries are held
// to the same evidence discipline as the location ledger and checked here too.
(function checkOrgClassOverrides() {
  const file = 'data/orgclass-overrides.json';
  const full = path.join(ROOT, file);
  if (!fs.existsSync(full)) {
    console.log(`${file}: absent (no class has been corrected by hand)`);
    return;
  }
  const { entries, problems: loadProblems } = orgclassOverrides.load(full);
  if (loadProblems.length) {
    loadProblems.forEach((problem) => problems.push(`${file}: ${problem}`));
    return;
  }
  const withdrawn = entries.filter((entry) => entry.class === 'none').length;
  console.log(`${file}: ok (${entries.length} entries - ${entries.length - withdrawn} set, ${withdrawn} withdrawn)`);
})();

// data/iplocation-overrides.json is the one hand-edited input to the artifact:
// the corrections the build applies where the vendor's attribution of a block is
// wrong and the fleet inside it says so. It is checked through the same loader the
// build uses, so a bad entry fails the PR rather than the monthly build.
(() => {
  const file = 'data/iplocation-overrides.json';
  const ledger = overrides.load(path.join(ROOT, file));
  if (ledger.problems.length) {
    ledger.problems.forEach((problem) => problems.push(`${file}: ${problem}`));
    return;
  }
  console.log(`${file}: ok (${ledger.entries.length} ${ledger.entries.length === 1 ? 'entry' : 'entries'})`);

  // The build marks an entry no-op when the rows it covers already carry its
  // values: the vendor has caught up and the correction now corrects nothing.
  // Retiring it is a person's edit, so this is a notice and never a failure - a
  // stale entry is inert, and failing CI on one would block unrelated policy
  // changes until somebody tidied up.
  let report;
  try {
    report = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/iplocation-build-report.json'), 'utf8'));
  } catch {
    return;
  }
  (report.overrides?.entries ?? []).filter((entry) => entry.noop).forEach((entry) => {
    const claim = `${entry.country ?? 'country unchanged'} / ${entry.region ?? 'no region'}`;
    const why = entry.rowsTouched === 0
      ? 'no table row covers the range — check it for a typo'
      : 'the table already carries its values — the vendor has caught up';
    console.log(`WARNING ${file}: ${entry.range} (${claim}, added ${entry.added}) is retirable: ${why}; delete the entry`);
  });
})();

// blocklist.json is the source blockedrepositories.json is derived from, so it
// carries two obligations the flat document cannot: every entry names the kind of
// thing it refuses, and the artifact beside it is exactly what the projection would
// write. A hand-edited artifact is the failure worth catching — it would enforce
// something the source does not say, until the next build silently reverted it.
(() => {
  const file = 'blocklist.json';
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(path.join(ROOT, file), 'utf8'));
  } catch (error) {
    problems.push(`${file}: not readable as JSON — ${error.message}`);
    return;
  }

  const shapeProblems = blocklist.documentProblems(parsed);
  if (shapeProblems.length) {
    shapeProblems.forEach((problem) => problems.push(`${file}: ${problem}`));
    return;
  }

  const expected = `${JSON.stringify(blocklist.projectToRepositories(parsed), null, 2)}\n`;
  const actual = fs.readFileSync(path.join(ROOT, 'blockedrepositories.json'), 'utf8');
  if (expected !== actual) {
    problems.push('blockedrepositories.json: does not match blocklist.json — it is generated, run scripts/build-blockedrepositories.js');
    return;
  }

  const counts = parsed.reduce((acc, entry) => ({ ...acc, [entry.kind]: (acc[entry.kind] ?? 0) + 1 }), {});
  const summary = Object.keys(blocklist.KINDS)
    .filter((kind) => counts[kind])
    .map((kind) => `${counts[kind]} ${kind}`)
    .join(', ');
  console.log(`${file}: ok (${parsed.length} entries — ${summary})`);

  // An expired client ban is inert on every node, so it never fails CI; it is
  // named here so it is deleted rather than left to look as if it were in force.
  const today = new Date().toISOString().slice(0, 10);
  parsed.filter((entry) => entry.kind === 'client' && entry.expires < today)
    .forEach((entry) => console.log(`WARNING ${file}: client ${entry.value} expired ${entry.expires}; delete the entry`));
})();

(() => {
  const file = 'containerdos.json';
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(path.join(ROOT, file), 'utf8'));
  } catch (error) {
    problems.push(`${file}: not readable as JSON — ${error.message}`);
    return;
  }
  if (typeof parsed !== 'boolean') {
    problems.push(`${file}: must be true or false`);
    return;
  }
  console.log(`${file}: ok (${parsed ? 'container nodes held in DOS' : 'container nodes reported, not held'})`);
})();

(() => {
  const file = 'udpportdos.json';
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(path.join(ROOT, file), 'utf8'));
  } catch (error) {
    problems.push(`${file}: not readable as JSON — ${error.message}`);
    return;
  }
  if (typeof parsed !== 'boolean') {
    problems.push(`${file}: must be true or false`);
    return;
  }
  console.log(`${file}: ok (${parsed ? 'UDP port failures count toward DOS' : 'UDP port failures reported, not counted'})`);
})();

(() => {
  const file = 'unpaidallowances.json';
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(path.join(ROOT, file), 'utf8'));
  } catch (error) {
    problems.push(`${file}: not readable as JSON — ${error.message}`);
    return;
  }
  const shapeProblems = unpaidAllowances.documentProblems(parsed);
  if (shapeProblems.length) {
    shapeProblems.forEach((problem) => problems.push(`${file}: ${problem}`));
    return;
  }
  console.log(`${file}: ok (client ${parsed.clientTagCap}, operator ${parsed.originKeyCap}, ${parsed.submitters.length} submitter range(s))`);
  // An expired submitter range grants nothing on any node; named so it is deleted or renewed.
  const today = new Date().toISOString().slice(0, 10);
  parsed.submitters.filter((entry) => entry.expires < today)
    .forEach((entry) => console.log(`WARNING ${file}: submitter ${entry.value} expired ${entry.expires}; delete or renew the entry`));
  // A range still in force is named once it is within SUBMITTER_RENEW_DAYS of its end. The
  // window is longer than the month between baseline runs, so at least one run warns.
  const renewBy = new Date(Date.parse(today) + SUBMITTER_RENEW_DAYS * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  parsed.submitters.filter((entry) => entry.expires >= today && entry.expires <= renewBy)
    .forEach((entry) => console.log(`WARNING ${file}: submitter ${entry.value} expires ${entry.expires}; renew the entry or let it lapse`));
})();

(() => {
  const file = 'teamholds.json';
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(path.join(ROOT, file), 'utf8'));
  } catch (error) {
    problems.push(`${file}: not readable as JSON — ${error.message}`);
    return;
  }
  const shapeProblems = teamHolds.documentProblems(parsed);
  if (shapeProblems.length) {
    shapeProblems.forEach((problem) => problems.push(`${file}: ${problem}`));
    return;
  }
  console.log(`${file}: ok (${Object.keys(parsed).length} group(s)); scripts/teamholds-reach.js lists the nodes each names`);
})();

if (problems.length) {
  console.error('\nPolicy validation failed:');
  problems.forEach((problem) => console.error(`  - ${problem}`));
  process.exit(1);
}

console.log('\nAll policy documents valid.');
