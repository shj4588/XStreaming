import {storage} from './mmkv';

/**
 * Stable Xbox device identity.
 *
 * Xbox binds the device token to both the proof-of-possession EC key and the
 * Id/SerialNumber used at registration. Generating a new key pair and fresh
 * random UUIDs on every launch makes Xbox see a brand-new device each time,
 * which causes repeated 400s during device authentication and forces the user
 * to sign in again. Persisting all four values keeps the device identity
 * stable across restarts and token refreshes.
 */
export type DeviceIdentity = {
  privateKeyPem: string;
  keyX: string;
  keyY: string;
  id: string;
  serialNumber: string;
};

const STORE_KEY = 'xal.device.identity';

export const getDeviceIdentity = (): DeviceIdentity | undefined => {
  try {
    const raw = storage.getString(STORE_KEY);
    if (!raw) {
      return undefined;
    }
    const parsed = JSON.parse(raw) as DeviceIdentity;
    if (
      !parsed.privateKeyPem ||
      !parsed.keyX ||
      !parsed.keyY ||
      !parsed.id ||
      !parsed.serialNumber
    ) {
      return undefined;
    }
    return parsed;
  } catch {
    return undefined;
  }
};

export const saveDeviceIdentity = (identity: DeviceIdentity): void => {
  storage.set(STORE_KEY, JSON.stringify(identity));
};

export const clearDeviceIdentity = (): void => {
  storage.delete(STORE_KEY);
};
