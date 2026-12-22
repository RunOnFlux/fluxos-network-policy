#!/usr/bin/env node
'use strict';

// What teamholds.json reaches on the network now: for each group, the nodes on the
// deterministic node list it names, and whether its untilHeight lies above the chain's tip and
// no more than MAX_HOLD_BLOCKS above it. Fails on a height out of that range. A network that does
// not answer is reported and fails nothing: validate.js is the shape check every change must pass.

const fs = require('fs');
const path = require('path');

const { MAX_HOLD_BLOCKS, documentProblems, namesNode } = require('./teamholds');

const API = process.env.FLUX_API || 'https://api.runonflux.io';
const TIMEOUT_MS = 30000;
const FILE = path.join(__dirname, '..', 'teamholds.json');

async function apiData(route) {
  const response = await fetch(`${API}${route}`, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!response.ok) throw new Error(`${route}: HTTP ${response.status}`);
  const body = await response.json();
  if (body.status !== 'success') throw new Error(`${route}: ${JSON.stringify(body.data)}`);
  return body.data;
}

async function main() {
  const parsed = JSON.parse(fs.readFileSync(FILE, 'utf8'));
  const shape = documentProblems(parsed);
  if (shape.length) {
    shape.forEach((problem) => console.error(`teamholds.json: ${problem}`));
    process.exit(1);
  }
  const names = Object.keys(parsed);
  if (!names.length) {
    console.log('teamholds.json: no groups');
    return;
  }

  let tip;
  let list;
  try {
    [tip, list] = await Promise.all([
      apiData('/daemon/getblockcount'),
      apiData('/daemon/viewdeterministiczelnodelist'),
    ]);
  } catch (error) {
    console.log(`NOTE: ${API} did not answer (${error.message}); reach and heights not checked`);
    return;
  }
  const nodes = list.map((entry) => ({
    collateral: `${entry.txhash}:${entry.outidx}`,
    ip: String(entry.ip).replace(/:\d+$/, ''),
    address: entry.ip,
  }));

  const problems = [];
  names.forEach((name) => {
    const group = parsed[name];
    const named = nodes.filter((node) => namesNode(group, node));
    console.log(`${name} (${group.outOfService === true ? 'out of service' : 'held'}, until ${group.untilHeight}): ${named.length} of ${nodes.length} nodes`);
    named.forEach((node) => console.log(`  ${node.address} ${node.collateral}`));
    if (group.untilHeight <= tip) {
      problems.push(`${name}: untilHeight ${group.untilHeight} is at or below the tip ${tip}; it holds nothing`);
    } else if (group.untilHeight > tip + MAX_HOLD_BLOCKS) {
      problems.push(`${name}: untilHeight ${group.untilHeight} is more than ${MAX_HOLD_BLOCKS} blocks above the tip ${tip}`);
    }
  });
  if (problems.length) {
    problems.forEach((problem) => console.error(`teamholds.json: ${problem}`));
    process.exit(1);
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
