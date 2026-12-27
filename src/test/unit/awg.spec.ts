import { describe, expect, test } from 'vitest';

import {
  CustomAwgInitSchema,
  DualStackInterfaceUpdateSchema,
  InterfaceUpdateSchema,
} from '#shared/contracts/interface';
import {
  AwgRangeSchema,
  HHeaderProtectionSchema,
  HSchema,
  JcSchema,
  JmaxSchema,
  JminSchema,
  KeySchema,
  SSchema,
} from '#shared/contracts/validation';

/** Any valid 32 byte base64 key, generated with `wg genkey` */
const KEY = 'JPJ2DWzJbwrRkY6cPbZaJasL6bHQOM6J2Ollx4D/OHU=';

const wgInterface = {
  jC: 7,
  jMin: 10,
  jMax: 1000,
  s1: 128,
  s2: 56,
  s3: null,
  s4: null,
  h1: '5',
  h2: null,
  h3: null,
  h4: null,
  i1: null,
  i2: null,
  i3: null,
  i4: null,
  i5: null,
  headerProtectionKey: null,
  contentPaddingAddition: null,
  rekeyAfterTime: null,
  rekeyTimeout: null,
  rejectAfterTime: null,
  keepaliveTimeout: null,
  maxHandshakeAttempts: null,
  randomTrailers: null,
  disableCookies: null,
};

describe('AwgRangeSchema', () => {
  test('accepts a single number and an inclusive range', () => {
    expect(AwgRangeSchema.parse('30')).toBe('30');
    expect(AwgRangeSchema.parse('30-90')).toBe('30-90');
    expect(AwgRangeSchema.parse(' 30 - 90 ')).toBe('30-90');
    expect(AwgRangeSchema.parse('0')).toBe('0');
    expect(AwgRangeSchema.parse(null)).toBeNull();
  });

  test('collapses a range with identical bounds', () => {
    expect(AwgRangeSchema.parse('30-30')).toBe('30');
  });

  test('rejects values the awg parser would truncate or refuse', () => {
    expect(() => AwgRangeSchema.parse('65536')).toThrow();
    expect(() => AwgRangeSchema.parse('90-30')).toThrow();
    expect(() => AwgRangeSchema.parse('-5')).toThrow();
    expect(() => AwgRangeSchema.parse('1-2-3')).toThrow();
    expect(() => AwgRangeSchema.parse('abc')).toThrow();
    expect(() => AwgRangeSchema.parse('')).toThrow();
  });

  test('limits H1-H4 to 5 through 2147483647', () => {
    expect(HSchema.parse('5')).toBe('5');
    expect(() => HSchema.parse('4')).toThrow();
    expect(HSchema.parse('5-2147483647')).toBe('5-2147483647');
    expect(() => HSchema.parse('5-2147483648')).toThrow();
  });

  test('limits header-protected H1-H4 to 1 through 2147483647', () => {
    expect(HHeaderProtectionSchema.parse('1')).toBe('1');
    expect(HHeaderProtectionSchema.parse(' 1 - 1 ')).toBe('1');
    expect(HHeaderProtectionSchema.parse('1-2147483647')).toBe('1-2147483647');
    expect(HHeaderProtectionSchema.parse(null)).toBeNull();
    expect(() => HHeaderProtectionSchema.parse('0')).toThrow();
    expect(() => HHeaderProtectionSchema.parse('0-5')).toThrow();
    expect(() => HHeaderProtectionSchema.parse('2147483648')).toThrow();
    expect(() => HHeaderProtectionSchema.parse('1-2147483648')).toThrow();
  });
});

describe('KeySchema', () => {
  test('accepts a 32 byte base64 key', () => {
    expect(KeySchema.parse(KEY)).toBe(KEY);
    expect(KeySchema.parse(null)).toBeNull();
  });

  test('rejects keys of the wrong length or encoding', () => {
    expect(() => KeySchema.parse('too-short')).toThrow();
    expect(() => KeySchema.parse(KEY.slice(0, -1))).toThrow();
    expect(() => KeySchema.parse(`${KEY}${KEY}`)).toThrow();
    // non canonical: the trailing bits of the last character are not zero
    expect(() => KeySchema.parse(`${KEY.slice(0, 42)}B=`)).toThrow();
  });

  test('rejects newlines that would inject extra config lines', () => {
    expect(() =>
      KeySchema.parse(`${KEY}\nPostUp = touch /tmp/pwned`)
    ).toThrow();
  });
});

describe('InterfaceUpdateSchema', () => {
  const base = {
    ipv4Cidr: '10.8.0.0/24',
    ipv6Cidr: 'fdcc:ad94:bacf:61a3::/64',
    mtu: 1420,
    routingTable: 'auto',
    ...wgInterface,
    port: 51820,
    device: 'eth0',
    enabled: true,
    firewallEnabled: false,
  };

  test('accepts an interface without header protection', () => {
    expect(() => InterfaceUpdateSchema.parse(base)).not.toThrow();
  });

  test('requires S1-S4 to be at least 12 when a key is set', () => {
    const result = InterfaceUpdateSchema.safeParse({
      ...base,
      headerProtectionKey: KEY,
    });

    expect(result.success).toBe(false);
    expect(result.error?.issues.map((issue) => issue.path[0])).toEqual([
      's3',
      's4',
    ]);
  });

  test('accepts header protection with large enough junk sizes', () => {
    expect(() =>
      InterfaceUpdateSchema.parse({
        ...base,
        headerProtectionKey: KEY,
        s3: 12,
        s4: 40,
      })
    ).not.toThrow();
  });

  describe.each([
    ['InterfaceUpdateSchema', InterfaceUpdateSchema],
    ['DualStackInterfaceUpdateSchema', DualStackInterfaceUpdateSchema],
  ])('%s header protection H1-H4 validation', (_name, schema) => {
    const protectedBase = {
      ...base,
      headerProtectionKey: KEY,
      s1: 12,
      s2: 12,
      s3: 12,
      s4: 12,
    };

    test('accepts recommended H1=1, H2=2, H3=3, H4=4 with header protection enabled', () => {
      const parsed = schema.parse({
        ...protectedBase,
        h1: '1',
        h2: '2',
        h3: '3',
        h4: '4',
      });
      expect(parsed).toMatchObject({ h1: '1', h2: '2', h3: '3', h4: '4' });
    });

    test('accepts other valid H values and ranges with header protection enabled', () => {
      const parsed = schema.parse({
        ...protectedBase,
        h1: ' 1 - 1 ',
        h2: '2-4',
        h3: '5',
        h4: '2147483647',
      });
      expect(parsed).toMatchObject({
        h1: '1',
        h2: '2-4',
        h3: '5',
        h4: '2147483647',
      });
      expect(() =>
        schema.parse({
          ...protectedBase,
          h1: null,
          h2: null,
          h3: null,
          h4: null,
        })
      ).not.toThrow();
    });

    test.each(['0', '0-5', '2147483648', '1-2147483648'])(
      'rejects out-of-range H value %s with header protection enabled',
      (invalid) => {
        const result = schema.safeParse({
          ...protectedBase,
          h1: invalid,
          h2: '2',
          h3: '3',
          h4: '4',
        });
        expect(result.success).toBe(false);
        expect(result.error?.issues.map((issue) => issue.path[0])).toContain(
          'h1'
        );
      }
    );

    test.each([
      'too-short',
      '',
      `${KEY.slice(0, 42)}B=`,
      `${KEY}\nPostUp = touch /tmp/pwned`,
    ])(
      'rejects invalid headerProtectionKey %j even with recommended H values',
      (invalidKey) => {
        const result = schema.safeParse({
          ...protectedBase,
          headerProtectionKey: invalidKey,
          h1: '1',
          h2: '2',
          h3: '3',
          h4: '4',
        });
        expect(result.success).toBe(false);
        expect(result.error?.issues.map((issue) => issue.path[0])).toContain(
          'headerProtectionKey'
        );
      }
    );

    test.each(['s1', 's2', 's3', 's4'] as const)(
      'rejects %s below 12 when header protection is enabled with H1-H4=1..4',
      (field) => {
        for (const invalidSize of [null, 0, 11]) {
          const result = schema.safeParse({
            ...protectedBase,
            h1: '1',
            h2: '2',
            h3: '3',
            h4: '4',
            [field]: invalidSize,
          });
          expect(result.success).toBe(false);
          expect(result.error?.issues.map((issue) => issue.path[0])).toEqual([
            field,
          ]);
        }
      }
    );

    test.each(['1', '2', '3', '4', '1-10'])(
      'rejects H value %s when header protection is disabled',
      (value) => {
        const result = schema.safeParse({
          ...base,
          headerProtectionKey: null,
          h1: value,
          h2: value,
          h3: value,
          h4: value,
        });
        expect(result.success).toBe(false);
        expect(result.error?.issues.map((issue) => issue.path[0])).toEqual([
          'h1',
          'h2',
          'h3',
          'h4',
        ]);
      }
    );

    test('accepts H values starting at 5 when header protection is disabled', () => {
      const parsed = schema.parse({
        ...base,
        headerProtectionKey: null,
        h1: '5',
        h2: '6',
        h3: '7-10',
        h4: '2147483647',
      });
      expect(parsed).toMatchObject({
        h1: '5',
        h2: '6',
        h3: '7-10',
        h4: '2147483647',
      });
    });

    test.each(['2147483648', '5-2147483648'])(
      'rejects H value %s above 2^31 - 1 when header protection is disabled',
      (invalid) => {
        const result = schema.safeParse({
          ...base,
          headerProtectionKey: null,
          h1: invalid,
        });
        expect(result.success).toBe(false);
        expect(result.error?.issues.map((issue) => issue.path[0])).toContain(
          'h1'
        );
      }
    );

    test('rejects Jmin greater than Jmax and allows Jmin equal to Jmax', () => {
      const invalid = schema.safeParse({
        ...base,
        jMin: 100,
        jMax: 50,
      });
      expect(invalid.success).toBe(false);
      expect(invalid.error?.issues.map((issue) => issue.path[0])).toContain(
        'jMin'
      );

      expect(
        schema.safeParse({
          ...base,
          jMin: 100,
          jMax: 100,
        }).success
      ).toBe(true);
    });
  });

  test('validates integer and non-negative bounds for Jc, Jmin, Jmax, and S1-S4', () => {
    expect(JcSchema.parse(1)).toBe(1);
    expect(JcSchema.parse(128)).toBe(128);
    expect(() => JcSchema.parse(0)).toThrow();
    expect(() => JcSchema.parse(1.5)).toThrow();
    expect(() => JcSchema.parse(129)).toThrow();

    expect(JminSchema.parse(0)).toBe(0);
    expect(JminSchema.parse(1279)).toBe(1279);
    expect(() => JminSchema.parse(-1)).toThrow();
    expect(() => JminSchema.parse(1.5)).toThrow();
    expect(() => JminSchema.parse(1280)).toThrow();

    expect(JmaxSchema.parse(0)).toBe(0);
    expect(JmaxSchema.parse(1280)).toBe(1280);
    expect(() => JmaxSchema.parse(-1)).toThrow();
    expect(() => JmaxSchema.parse(1.5)).toThrow();
    expect(() => JmaxSchema.parse(1281)).toThrow();

    expect(SSchema.parse(0)).toBe(0);
    expect(SSchema.parse(1132)).toBe(1132);
    expect(() => SSchema.parse(-1)).toThrow();
    expect(() => SSchema.parse(12.5)).toThrow();
    expect(() => SSchema.parse(1133)).toThrow();
  });

  test('CustomAwgInitSchema enforces all mandatory fields and reuses shared refinements', () => {
    const validCustom = {
      ...wgInterface,
      s1: 12,
      s2: 12,
      s3: 12,
      s4: 12,
      h1: '1',
      h2: '2',
      h3: '3',
      h4: '4',
      headerProtectionKey: KEY,
      randomTrailers: true,
      contentPaddingAddition: '0-20',
      rekeyAfterTime: '120',
      rekeyTimeout: '5',
      rejectAfterTime: '180',
      keepaliveTimeout: '10',
      maxHandshakeAttempts: '18',
      disableCookies: false,
    };

    expect(CustomAwgInitSchema.safeParse(validCustom).success).toBe(true);
    expect(
      CustomAwgInitSchema.safeParse({ ...validCustom, jMin: 50, jMax: 10 })
        .success
    ).toBe(false);
    expect(
      CustomAwgInitSchema.safeParse({ ...validCustom, s3: null }).success
    ).toBe(false);
  });
});
