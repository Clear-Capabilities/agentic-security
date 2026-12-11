import { BlockList, isIP } from 'node:net';

const denied = new BlockList();
denied.addSubnet('10.0.0.0', 8);
denied.addSubnet('127.0.0.0', 8);
denied.addSubnet('fc00::', 7, 'ipv6');
denied.addAddress('::1', 'ipv6');

export async function fetchRemote(url: URL, address: string) {
  if (denied.check(address, isIP(address) === 6 ? 'ipv6' : 'ipv4')) throw new Error('address not allowed');
  return fetch(url);
}
