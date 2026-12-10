import { BlockList } from 'node:net';

const denied = new BlockList();
denied.addSubnet('10.0.0.0', 8);
denied.addSubnet('127.0.0.0', 8);

export async function fetchRemote(url: URL, address: string) {
  if (denied.check(address)) throw new Error('address not allowed');
  return fetch(url);
}
