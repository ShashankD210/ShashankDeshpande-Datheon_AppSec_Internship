import { scrypt as scryptCb, randomBytes, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCb);
const PARAMS = { N: 16384, r: 8, p: 1 };

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const dk = await scrypt(password, salt, 64, PARAMS);
  return `${salt.toString('base64')}:${dk.toString('base64')}`;
}

export async function verifyPassword(password, stored) {
  const [s, h] = stored.split(':');
  const expected = Buffer.from(h, 'base64');
  const dk = await scrypt(password, Buffer.from(s, 'base64'), expected.length, PARAMS);
  return timingSafeEqual(dk, expected);
}
