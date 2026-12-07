import { randomBytes } from 'node:crypto';
import argon2 from 'argon2';

const OPTIONS = { type: argon2.argon2id, memoryCost: 65536, timeCost: 3, parallelism: 1 } as const;

export function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, OPTIONS);
}

let placeholderHash: Promise<string> | undefined;

/**
 * Login check for a user that may not exist. With no hash to check against, the password is still verified
 * against a throwaway hash (computed once per process), so the response takes as long as a wrong password for a
 * real user and its timing does not reveal which usernames exist. Always false for a missing user.
 */
export async function verifyLoginPassword(hash: string | null, password: string): Promise<boolean> {
  if (hash !== null) return verifyPassword(hash, password);
  placeholderHash ??= hashPassword(randomBytes(32).toString('base64url'));
  await verifyPassword(await placeholderHash, password);
  return false;
}

export async function verifyPassword(hash: string, password: string): Promise<boolean> {
  try {
    return await argon2.verify(hash, password);
  } catch {
    return false;
  }
}
