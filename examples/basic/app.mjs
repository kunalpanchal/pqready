// Synthetic discovery fixture; intentionally does not generate or use keys.
import { generateKeyPairSync } from 'node:crypto';
export const example = () => generateKeyPairSync('rsa', { modulusLength: 2048 });
