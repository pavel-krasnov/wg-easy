import { describe, expect, test } from 'vitest';

import { databaseFixture } from '../helpers/database';
import { resetCryptoMocks } from '../helpers/crypto';
import { mockVpnHost } from '../helpers/vpn';

import * as setup from '#server/features/setup';
import {
  AWG_INIT_ENV_MAP,
  parseCustomAwgConfig,
} from '#server/features/setup/awg';
import {
  generateClientConfig,
  generateServerConfig,
} from '#server/features/vpn/configuration';
import * as vpn from '#server/features/vpn/lifecycle';
import { WG_ENV } from '#server/utils/config';
import { roles } from '#shared/utils/permissions';

/** Canonical 32-byte base64 key */
const VALID_KEY = 'JPJ2DWzJbwrRkY6cPbZaJasL6bHQOM6J2Ollx4D/OHU=';

const VALID_ENV: Record<string, string> = {
  INIT_AWG_JC: '5',
  INIT_AWG_JMIN: '40',
  INIT_AWG_JMAX: '120',
  INIT_AWG_S1: '16',
  INIT_AWG_S2: '24',
  INIT_AWG_S3: '32',
  INIT_AWG_S4: '48',
  INIT_AWG_H1: '1',
  INIT_AWG_H2: '2',
  INIT_AWG_H3: '3',
  INIT_AWG_H4: '4',
  INIT_AWG_HEADER_PROTECTION_KEY: VALID_KEY,
  INIT_AWG_RANDOM_TRAILERS: 'true',
  INIT_AWG_CONTENT_PADDING_ADDITION: '10-40',
  INIT_AWG_REKEY_AFTER_TIME: '100-140',
  INIT_AWG_REKEY_TIMEOUT: '4-8',
  INIT_AWG_REJECT_AFTER_TIME: '160-200',
  INIT_AWG_KEEPALIVE_TIMEOUT: '8-12',
  INIT_AWG_MAX_HANDSHAKE_ATTEMPTS: '15-25',
  INIT_AWG_DISABLE_COOKIES: 'false',
};

const MANDATORY_ENV_KEYS = Object.keys(VALID_ENV);

const BASE_INIT_CONFIG = {
  username: 'admin',
  password: 'a-long-password',
  host: 'vpn.example.com',
  port: 51900,
  ipv4Cidr: '10.9.0.0/24',
  ipv6Cidr: 'fd00::/64',
  dns: ['1.1.1.1'],
  allowedIps: ['0.0.0.0/0', '::/0'],
  awgCustom: true,
  amneziaEnabled: true,
};

async function initFixture() {
  const database = await databaseFixture();
  resetCryptoMocks();
  const host = mockVpnHost();
  return { ...database, ...host };
}

describe('custom AmneziaWG 3.1 initialization', () => {
  test('persists a complete valid custom configuration and completes setup atomically', async () => {
    const { store } = await initFixture();
    const initialDefaults = await store.userConfigs.get();

    await setup.initialize({
      ...BASE_INIT_CONFIG,
      awgEnv: VALID_ENV,
    });

    expect(await setup.status()).toEqual({ step: 0, done: true });
    expect(await store.interfaces.get()).toMatchObject({
      port: 51900,
      ipv4Cidr: '10.9.0.0/24',
      ipv6Cidr: 'fd00::/64',
      jC: 5,
      jMin: 40,
      jMax: 120,
      s1: 16,
      s2: 24,
      s3: 32,
      s4: 48,
      h1: '1',
      h2: '2',
      h3: '3',
      h4: '4',
      i1: null,
      i2: null,
      i3: null,
      i4: null,
      i5: null,
      headerProtectionKey: VALID_KEY,
      randomTrailers: true,
      contentPaddingAddition: '10-40',
      rekeyAfterTime: '100-140',
      rekeyTimeout: '4-8',
      rejectAfterTime: '160-200',
      keepaliveTimeout: '8-12',
      maxHandshakeAttempts: '15-25',
      disableCookies: false,
    });
    // Per-client userConfig defaults must not be overwritten by server init.
    expect(await store.userConfigs.get()).toMatchObject({
      defaultJC: initialDefaults.defaultJC,
      defaultJMin: initialDefaults.defaultJMin,
      defaultJMax: initialDefaults.defaultJMax,
      defaultI1: null,
      defaultI2: null,
      defaultI3: null,
      defaultI4: null,
      defaultI5: null,
      host: 'vpn.example.com',
      port: 51900,
    });
  });

  test('accepts on/off booleans, whitespace-padded ranges, and equal range bounds', () => {
    const parsed = parseCustomAwgConfig({
      ...VALID_ENV,
      INIT_AWG_RANDOM_TRAILERS: 'off',
      INIT_AWG_DISABLE_COOKIES: 'on',
      INIT_AWG_CONTENT_PADDING_ADDITION: ' 0 ',
      INIT_AWG_REKEY_AFTER_TIME: ' 120 - 120 ',
      INIT_AWG_REKEY_TIMEOUT: '5-10',
      INIT_AWG_REJECT_AFTER_TIME: '65535',
      INIT_AWG_KEEPALIVE_TIMEOUT: '0-65535',
      INIT_AWG_MAX_HANDSHAKE_ATTEMPTS: ' 10 - 20 ',
      INIT_AWG_H1: ' 1 - 1 ',
      INIT_AWG_H2: '2-4',
      INIT_AWG_H3: '5',
      INIT_AWG_H4: '2147483647',
      INIT_AWG_JMIN: '0',
      INIT_AWG_JMAX: '0',
    });

    expect(parsed).toMatchObject({
      randomTrailers: false,
      disableCookies: true,
      contentPaddingAddition: '0',
      rekeyAfterTime: '120',
      rekeyTimeout: '5-10',
      rejectAfterTime: '65535',
      keepaliveTimeout: '0-65535',
      maxHandshakeAttempts: '10-20',
      h1: '1',
      h2: '2-4',
      h3: '5',
      h4: '2147483647',
      jMin: 0,
      jMax: 0,
    });
  });

  test('refuses custom mode when AmneziaWG is not enabled and leaves database uninitialized', async () => {
    const { store } = await initFixture();
    const beforeInterface = await store.interfaces.get();
    const beforeDefaults = await store.userConfigs.get();

    await expect(
      setup.initialize({
        ...BASE_INIT_CONFIG,
        amneziaEnabled: false,
        awgEnv: VALID_ENV,
      })
    ).rejects.toThrow(/INIT_AWG_CUSTOM=true requires AmneziaWG to be enabled/);

    expect(await setup.status()).toEqual({ step: 1, done: false });
    expect(await store.users.count()).toBe(0);
    expect(await store.interfaces.get()).toEqual(beforeInterface);
    expect(await store.userConfigs.get()).toEqual(beforeDefaults);
  });

  test.each(MANDATORY_ENV_KEYS)(
    'rejects missing mandatory variable %s without partial initialization',
    async (envKey) => {
      const { store } = await initFixture();
      const beforeInterface = await store.interfaces.get();
      const beforeDefaults = await store.userConfigs.get();
      const env = Object.fromEntries(
        Object.entries(VALID_ENV).filter(([key]) => key !== envKey)
      );

      await expect(
        setup.initialize({
          ...BASE_INIT_CONFIG,
          awgEnv: env,
        })
      ).rejects.toThrow(envKey);

      expect(await setup.status()).toEqual({ step: 1, done: false });
      expect(await store.users.count()).toBe(0);
      expect(await store.interfaces.get()).toEqual(beforeInterface);
      expect(await store.userConfigs.get()).toEqual(beforeDefaults);
    }
  );

  const invalidCases: Array<[string, string]> = [
    ['INIT_AWG_JC', '0'],
    ['INIT_AWG_JC', '129'],
    ['INIT_AWG_JC', '3.5'],
    ['INIT_AWG_JC', '5abc'],
    ['INIT_AWG_JMIN', '-1'],
    ['INIT_AWG_JMIN', '1280'],
    ['INIT_AWG_JMIN', '12.5'],
    ['INIT_AWG_JMAX', '-1'],
    ['INIT_AWG_JMAX', '1281'],
    ['INIT_AWG_JMAX', '20'], // below VALID_ENV.INIT_AWG_JMIN (40)
    ['INIT_AWG_S1', '11'],
    ['INIT_AWG_S1', '1133'],
    ['INIT_AWG_S1', '16.5'],
    ['INIT_AWG_S2', '11'],
    ['INIT_AWG_S2', '1133'],
    ['INIT_AWG_S3', '11'],
    ['INIT_AWG_S3', '1133'],
    ['INIT_AWG_S4', '11'],
    ['INIT_AWG_S4', '1133'],
    ['INIT_AWG_H1', '0'],
    ['INIT_AWG_H1', '2147483648'],
    ['INIT_AWG_H2', '0-5'],
    ['INIT_AWG_H3', '10-5'],
    ['INIT_AWG_H4', 'abc'],
    ['INIT_AWG_HEADER_PROTECTION_KEY', 'not-valid-base64!'],
    ['INIT_AWG_HEADER_PROTECTION_KEY', VALID_KEY.slice(0, -1)],
    ['INIT_AWG_RANDOM_TRAILERS', 'yes'],
    ['INIT_AWG_RANDOM_TRAILERS', '1'],
    ['INIT_AWG_DISABLE_COOKIES', 'no'],
    ['INIT_AWG_DISABLE_COOKIES', '0'],
    ['INIT_AWG_CONTENT_PADDING_ADDITION', '65536'],
    ['INIT_AWG_REKEY_AFTER_TIME', '90-30'],
    ['INIT_AWG_REKEY_TIMEOUT', '-5'],
    ['INIT_AWG_REJECT_AFTER_TIME', '1-2-3'],
    ['INIT_AWG_KEEPALIVE_TIMEOUT', 'abc'],
    ['INIT_AWG_MAX_HANDSHAKE_ATTEMPTS', ''],
  ];

  test.each(invalidCases)(
    'rejects invalid mandatory variable %s=%j without partial initialization',
    async (envKey, badValue) => {
      const { store } = await initFixture();
      const beforeInterface = await store.interfaces.get();
      const env = { ...VALID_ENV, [envKey]: badValue };

      await expect(
        setup.initialize({
          ...BASE_INIT_CONFIG,
          awgEnv: env,
        })
      ).rejects.toThrow(envKey);

      expect(await setup.status()).toEqual({ step: 1, done: false });
      expect(await store.users.count()).toBe(0);
      expect(await store.interfaces.get()).toEqual(beforeInterface);
    }
  );

  test.each([
    ['invalid base64 characters', '@@@invalid@@@'],
    ['non-canonical trailing bits', `${VALID_KEY.slice(0, 42)}B=`],
    ['too short decoded length', Buffer.alloc(16, 1).toString('base64')],
    ['too long decoded length', Buffer.alloc(33, 1).toString('base64')],
    ['missing padding character', VALID_KEY.slice(0, -1)],
    ['empty key', ''],
    ['newline injection', `${VALID_KEY}\nPostUp = touch /tmp/pwned`],
  ])(
    'rejects HeaderProtectionKey (%s) without echoing the secret',
    (_label, badKey) => {
      let thrown: Error | undefined;
      try {
        parseCustomAwgConfig({
          ...VALID_ENV,
          INIT_AWG_HEADER_PROTECTION_KEY: badKey,
        });
      } catch (error) {
        thrown = error as Error;
      }

      expect(thrown).toBeInstanceOf(Error);
      expect(thrown?.message).toContain('INIT_AWG_HEADER_PROTECTION_KEY');
      if (badKey.length > 0) {
        expect(thrown?.message).not.toContain(badKey);
      }
    }
  );

  test.each([
    'INIT_AWG_S1',
    'INIT_AWG_S2',
    'INIT_AWG_S3',
    'INIT_AWG_S4',
  ] as const)(
    'requires %s to be at least 12 when HeaderProtectionKey is enabled',
    (envKey) => {
      for (const size of ['0', '1', '11']) {
        expect(() =>
          parseCustomAwgConfig({ ...VALID_ENV, [envKey]: size })
        ).toThrow(envKey);
      }
      expect(() =>
        parseCustomAwgConfig({ ...VALID_ENV, [envKey]: '12' })
      ).not.toThrow();
    }
  );

  test.each([
    'INIT_AWG_I1',
    'INIT_AWG_I2',
    'INIT_AWG_I3',
    'INIT_AWG_I4',
    'INIT_AWG_I5',
  ] as const)(
    'allows optional %s to be supplied individually while others remain unset',
    async (envKey) => {
      const { store } = await initFixture();
      const signature = '<b 0xc000000001><r 8>';

      await setup.initialize({
        ...BASE_INIT_CONFIG,
        awgEnv: { ...VALID_ENV, [envKey]: signature },
      });

      const saved = await store.interfaces.get();
      for (const field of ['i1', 'i2', 'i3', 'i4', 'i5'] as const) {
        if (AWG_INIT_ENV_MAP[field] === envKey) {
          expect(saved[field]).toBe(signature);
        } else {
          expect(saved[field]).toBeNull();
        }
      }
    }
  );

  test.each([
    ['INIT_AWG_I1', ''],
    ['INIT_AWG_I2', '   '],
    ['INIT_AWG_I3', '__proto__'],
    ['INIT_AWG_I4', 'constructor'],
    ['INIT_AWG_I5', '<b 0x01>\nPostUp = evil'],
  ])('rejects invalid optional %s=%j', (envKey, badValue) => {
    expect(() =>
      parseCustomAwgConfig({ ...VALID_ENV, [envKey]: badValue })
    ).toThrow(envKey);
  });

  test('rolls back custom AWG settings when a subsequent setup step fails', async () => {
    const { store } = await initFixture();
    await store.users.insert({
      username: 'admin',
      name: 'Existing',
      role: roles.ADMIN,
      enabled: true,
      totpVerified: false,
    });
    const beforeInterface = await store.interfaces.get();

    await expect(
      setup.initialize({
        ...BASE_INIT_CONFIG,
        awgEnv: VALID_ENV,
      })
    ).rejects.toThrow('User already exists');

    expect(await store.interfaces.get()).toEqual(beforeInterface);
    expect(await setup.status()).toEqual({ step: 1, done: false });
  });

  test('generates consistent server and client configs without overwriting client overrides', async () => {
    const { store } = await initFixture();
    await setup.initialize({
      ...BASE_INIT_CONFIG,
      awgEnv: {
        ...VALID_ENV,
        INIT_AWG_JMIN: '0',
        INIT_AWG_I1: '<b 0xdeadbeef><r 4>',
      },
    });
    await store.clients.insert({
      id: 1,
      userId: 1,
      interfaceId: 'wg0',
      name: 'Device',
      enabled: true,
      privateKey: 'client-private',
      publicKey: 'client-public',
      ipv4Address: '10.9.0.2',
      ipv6Address: 'fd00::2',
      serverAllowedIps: [],
      persistentKeepalive: 25,
      jC: 9,
      jMin: 20,
      jMax: 80,
      i1: '<b 0x0102>',
      contentPaddingAddition: '5-15',
      rekeyAfterTime: '90-100',
      rekeyTimeout: '3-5',
      rejectAfterTime: '150-170',
      keepaliveTimeout: '6-9',
      maxHandshakeAttempts: '10-12',
      disableCookies: true,
    });

    const network = await store.interfaces.get();
    const hooks = await store.hooks.get();
    const defaults = await store.userConfigs.get();
    const client = (await store.clients.get(1))!;

    const serverConfig = generateServerConfig(network, hooks, [client], {
      amnezia: true,
    });
    const clientConfig = generateClientConfig(network, defaults, client, {
      amnezia: true,
    });

    // Server config contains custom AWG 3.1 parameters including Jmin = 0.
    for (const line of [
      'Jc = 5',
      'Jmin = 0',
      'Jmax = 120',
      'S1 = 16',
      'S2 = 24',
      'S3 = 32',
      'S4 = 48',
      'H1 = 1',
      'H2 = 2',
      'H3 = 3',
      'H4 = 4',
      'I1 = <b 0xdeadbeef><r 4>',
      `HeaderProtectionKey = ${VALID_KEY}`,
      'ContentPaddingAddition = 10-40',
      'RekeyAfterTime = 100-140',
      'RekeyTimeout = 4-8',
      'RejectAfterTime = 160-200',
      'KeepaliveTimeout = 8-12',
      'MaxHandshakeAttempts = 15-25',
      'RandomTrailers = on',
      'DisableCookies = off',
    ]) {
      expect(serverConfig).toContain(`${line}\n`);
    }
    expect(serverConfig).not.toMatch(/^I[2-5] =/m);

    // Client config inherits shared parameters from server and preserves client-owned parameters.
    for (const line of [
      'S1 = 16',
      'S2 = 24',
      'S3 = 32',
      'S4 = 48',
      'H1 = 1',
      'H2 = 2',
      'H3 = 3',
      'H4 = 4',
      `HeaderProtectionKey = ${VALID_KEY}`,
      'RandomTrailers = on',
      'Jc = 9',
      'Jmin = 20',
      'Jmax = 80',
      'I1 = <b 0x0102>',
      'ContentPaddingAddition = 5-15',
      'RekeyAfterTime = 90-100',
      'RekeyTimeout = 3-5',
      'RejectAfterTime = 150-170',
      'KeepaliveTimeout = 6-9',
      'MaxHandshakeAttempts = 10-12',
      'DisableCookies = on',
    ]) {
      expect(clientConfig).toContain(`${line}\n`);
    }
    expect(clientConfig).not.toMatch(/^I[2-5] =/m);
  });

  test('preserves custom settings across restarts and ignores INIT_AWG_* on existing databases', async () => {
    const previousExecutable = WG_ENV.WG_EXECUTABLE;
    WG_ENV.WG_EXECUTABLE = 'awg';
    try {
      const { store } = await initFixture();
      await setup.initialize({
        ...BASE_INIT_CONFIG,
        awgEnv: VALID_ENV,
      });
      await vpn.start();

      const afterFirstStart = await store.interfaces.get();
      expect(afterFirstStart).toMatchObject({
        h1: '1',
        h2: '2',
        h3: '3',
        h4: '4',
        headerProtectionKey: VALID_KEY,
        randomTrailers: true,
        disableCookies: false,
      });

      // Restart with completely invalid/missing INIT_AWG_* and Amnezia disabled.
      await vpn.stop();
      await setup.initialize({
        ...BASE_INIT_CONFIG,
        username: 'replacement',
        amneziaEnabled: false,
        awgEnv: { INIT_AWG_HEADER_PROTECTION_KEY: 'invalid' },
      });
      await vpn.start();

      expect(await store.interfaces.get()).toEqual(afterFirstStart);
      expect(await store.users.count()).toBe(1);
    } finally {
      WG_ENV.WG_EXECUTABLE = previousExecutable;
    }
  });

  test('preserves upstream automatic initialization when custom mode is disabled', async () => {
    const { store } = await initFixture();
    await setup.initialize({
      ...BASE_INIT_CONFIG,
      awgCustom: false,
      amneziaEnabled: false,
      awgEnv: { INIT_AWG_HEADER_PROTECTION_KEY: 'ignored-invalid' },
    });

    expect(await setup.status()).toEqual({ step: 0, done: true });
    expect(await store.interfaces.get()).toMatchObject({
      jC: 7,
      jMin: 10,
      jMax: 1000,
      s1: 128,
      s2: 56,
      s3: null,
      s4: null,
      h1: '0',
      h2: '0',
      h3: '0',
      h4: '0',
      headerProtectionKey: null,
      randomTrailers: null,
      disableCookies: null,
    });

    await vpn.start();
    const started = await store.interfaces.get();
    for (const field of ['h1', 'h2', 'h3', 'h4'] as const) {
      const value = Number(started[field]);
      expect(value).toBeGreaterThanOrEqual(5);
      expect(value).toBeLessThanOrEqual(2147483647);
    }
  });
});
