'use strict';

// teamholds.json: groups of nodes the Flux team holds, each with what is wrong, where the
// operator reaches the team, the chain height it holds until, whether it takes its nodes out of
// service, and the nodes it names.
// Mirrors the reader in FluxOS (ZelBack/src/services/teamHoldService.js): a node ignores a group
// this refuses, and keeps the others.

const net = require('net');

const FIELDS = ['message', 'contact', 'untilHeight', 'outOfService', 'match'];
const MATCH_KEYS = ['collateral', 'ip', 'cidr'];
const MAX_MESSAGE_LENGTH = 500;
const MIN_CIDR_PREFIX = 16;
const COLLATERAL = /^[0-9a-f]{64}:\d+$/;
// 90 days of 30-second blocks.
const MAX_HOLD_BLOCKS = 259200;

const isPlainObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

/**
 * @param {string} cidr
 * @returns {{network: number, prefix: number}|null}
 */
function parseCidr(cidr) {
  const [address, prefixText, ...rest] = cidr.split('/');
  if (rest.length || !net.isIPv4(address) || !/^\d{1,2}$/.test(prefixText ?? '')) return null;
  const prefix = Number(prefixText);
  if (prefix < MIN_CIDR_PREFIX || prefix > 32) return null;
  return { network: ipv4ToNumber(address), prefix };
}

/**
 * @param {string} address A dotted IPv4 address.
 * @returns {number}
 */
function ipv4ToNumber(address) {
  return address.split('.').reduce((value, octet) => value * 256 + Number(octet), 0);
}

/**
 * Every problem with one group.
 * @param {string} name
 * @param {unknown} group
 * @returns {string[]}
 */
function groupProblems(name, group) {
  const at = `group ${name}`;
  if (!isPlainObject(group)) return [`${at}: must be an object`];
  const problems = [];
  Object.keys(group).filter((key) => !FIELDS.includes(key))
    .forEach((key) => problems.push(`${at}: unknown field ${key}`));
  const { message, contact, untilHeight, outOfService, match } = group;
  if (typeof message !== 'string' || !message.trim() || message.length > MAX_MESSAGE_LENGTH) {
    problems.push(`${at}: message must say what is wrong, in 1 to ${MAX_MESSAGE_LENGTH} characters`);
  }
  if (typeof contact !== 'string' || !contact.startsWith('https://')) {
    problems.push(`${at}: contact must be an https:// link`);
  }
  if (!Number.isSafeInteger(untilHeight) || untilHeight <= 0) {
    problems.push(`${at}: untilHeight must be a chain height`);
  }
  // A node reads anything but true as false; a value that is neither is a typo.
  if (outOfService !== undefined && typeof outOfService !== 'boolean') {
    problems.push(`${at}: outOfService must be true or false`);
  }
  if (!isPlainObject(match)) {
    problems.push(`${at}: match must be an object of ${MATCH_KEYS.join(', ')}`);
    return problems;
  }
  Object.keys(match).filter((key) => !MATCH_KEYS.includes(key))
    .forEach((key) => problems.push(`${at}: unknown match key ${key}`));
  const lists = { collateral: match.collateral ?? [], ip: match.ip ?? [], cidr: match.cidr ?? [] };
  const valid = {
    collateral: (entry) => COLLATERAL.test(entry),
    ip: (entry) => net.isIPv4(entry),
    cidr: (entry) => parseCidr(entry) !== null,
  };
  const shapes = {
    collateral: 'txhash:index, lowercase',
    ip: 'an IPv4 address',
    cidr: `an IPv4 range no wider than /${MIN_CIDR_PREFIX}`,
  };
  MATCH_KEYS.forEach((key) => {
    const list = lists[key];
    if (!Array.isArray(list)) {
      problems.push(`${at}: match.${key} must be an array`);
      return;
    }
    list.filter((entry) => typeof entry !== 'string' || !valid[key](entry))
      .forEach((entry) => problems.push(`${at}: match.${key} ${JSON.stringify(entry)} must be ${shapes[key]}`));
  });
  if (MATCH_KEYS.every((key) => Array.isArray(lists[key]) && !lists[key].length)) {
    problems.push(`${at}: match names no node`);
  }
  return problems;
}

/**
 * Every problem with the document.
 * @param {unknown} parsed The parsed teamholds.json
 * @returns {string[]}
 */
function documentProblems(parsed) {
  if (!isPlainObject(parsed)) return ['must be an object of group name -> group'];
  return Object.keys(parsed).flatMap((name) => groupProblems(name, parsed[name]));
}

/**
 * Whether a group names a node.
 * @param {object} group A group documentProblems accepts.
 * @param {{collateral: string, ip: string}} node `txhash:index` and a bare IPv4 address.
 * @returns {boolean}
 */
function namesNode(group, node) {
  const { collateral = [], ip = [], cidr = [] } = group.match;
  if (collateral.includes(node.collateral)) return true;
  if (!net.isIPv4(node.ip)) return false;
  if (ip.includes(node.ip)) return true;
  const address = ipv4ToNumber(node.ip);
  return cidr.map(parseCidr).some((range) => {
    const size = 2 ** (32 - range.prefix);
    return Math.floor(address / size) === Math.floor(range.network / size);
  });
}

module.exports = {
  MAX_HOLD_BLOCKS,
  documentProblems,
  namesNode,
};
