import z from 'zod';
import isCidr from 'is-cidr';

import {
  AwgRangeSchema,
  EnabledSchema,
  HHeaderProtectionSchema,
  HSchema,
  ISchema,
  Ipv6MtuSchema,
  JcSchema,
  JmaxSchema,
  JminSchema,
  KeySchema,
  MtuSchema,
  PortSchema,
  RoutingTableSchema,
  SSchema,
  safeStringRefine,
  t,
} from '#shared/contracts/validation';

const device = z
  .string({ message: t('validation.interface.device') })
  .min(1, t('validation.interface.device'))
  .pipe(safeStringRefine);

const cidr4 = z
  .string({ message: t('validation.interface.cidr') })
  .min(1, { message: t('validation.interface.cidr') })
  .refine((value) => isCidr.v4(value), {
    message: t('validation.interface.cidrValid'),
  })
  .pipe(safeStringRefine);

const cidr6 = z
  .string({ message: t('validation.interface.cidr') })
  .min(1, { message: t('validation.interface.cidr') })
  .refine((value) => isCidr.v6(value), {
    message: t('validation.interface.cidrValid'),
  })
  .pipe(safeStringRefine);

/**
 * Header protection uses the first 12 bytes of every junk prefix as the nonce
 * for its cipher, so all four junk sizes have to be at least that large.
 */
const HEADER_PROTECTION_MIN_JUNK_SIZE = 12;

const awgFields = {
  jC: JcSchema,
  jMin: JminSchema,
  jMax: JmaxSchema,
  s1: SSchema,
  s2: SSchema,
  s3: SSchema,
  s4: SSchema,
  h1: HHeaderProtectionSchema,
  h2: HHeaderProtectionSchema,
  h3: HHeaderProtectionSchema,
  h4: HHeaderProtectionSchema,
  i1: ISchema,
  i2: ISchema,
  i3: ISchema,
  i4: ISchema,
  i5: ISchema,
  headerProtectionKey: KeySchema,
  contentPaddingAddition: AwgRangeSchema,
  rekeyAfterTime: AwgRangeSchema,
  rekeyTimeout: AwgRangeSchema,
  rejectAfterTime: AwgRangeSchema,
  keepaliveTimeout: AwgRangeSchema,
  maxHandshakeAttempts: AwgRangeSchema,
  randomTrailers: z.boolean().nullable(),
  disableCookies: z.boolean().nullable(),
};

export const REQUIRED_AWG_INIT_FIELDS = [
  'jC',
  'jMin',
  'jMax',
  's1',
  's2',
  's3',
  's4',
  'h1',
  'h2',
  'h3',
  'h4',
  'headerProtectionKey',
  'randomTrailers',
  'contentPaddingAddition',
  'rekeyAfterTime',
  'rekeyTimeout',
  'rejectAfterTime',
  'keepaliveTimeout',
  'maxHandshakeAttempts',
  'disableCookies',
] as const;

export const OPTIONAL_AWG_INIT_FIELDS = ['i1', 'i2', 'i3', 'i4', 'i5'] as const;

type AwgRefinementData = {
  jMin: number | null;
  jMax: number | null;
  s1: number | null;
  s2: number | null;
  s3: number | null;
  s4: number | null;
  h1: string | null;
  h2: string | null;
  h3: string | null;
  h4: string | null;
  headerProtectionKey: string | null;
};

function refineAwgFields(
  data: AwgRefinementData,
  ctx: z.RefinementCtx,
  options: { skipMissingJunkSize?: boolean } = {}
) {
  if (data.jMin !== null && data.jMax !== null && data.jMin > data.jMax) {
    ctx.addIssue({
      code: 'custom',
      path: ['jMin'],
      message: t('validation.interface.jMinMax'),
    });
  }

  if (data.headerProtectionKey === null) {
    for (const header of ['h1', 'h2', 'h3', 'h4'] as const) {
      if (!HSchema.safeParse(data[header]).success) {
        ctx.addIssue({
          code: 'custom',
          path: [header],
          message: t('validation.messages.validNumberRange'),
        });
      }
    }
    return;
  }

  for (const junk of ['s1', 's2', 's3', 's4'] as const) {
    const size = data[junk];

    if (size === null) {
      if (!options.skipMissingJunkSize) {
        ctx.addIssue({
          code: 'custom',
          path: [junk],
          message: t('validation.interface.headerProtectionJunkSize'),
        });
      }
      continue;
    }

    if (size < HEADER_PROTECTION_MIN_JUNK_SIZE) {
      ctx.addIssue({
        code: 'custom',
        path: [junk],
        message: t('validation.interface.headerProtectionJunkSize'),
      });
    }
  }
}

export const CustomAwgInitSchema = z
  .object(awgFields)
  .superRefine((data, ctx) => {
    for (const field of REQUIRED_AWG_INIT_FIELDS) {
      if (data[field] === null) {
        ctx.addIssue({
          code: 'custom',
          path: [field],
          message: t('validation.messages.required'),
        });
      }
    }
    refineAwgFields(data, ctx, { skipMissingJunkSize: true });
  });

export const InterfaceUpdateSchema = z
  .object({
    device: device,
    port: PortSchema,
    mtu: MtuSchema,
    routingTable: RoutingTableSchema,
    ...awgFields,

    enabled: EnabledSchema,
    firewallEnabled: EnabledSchema,
  })
  .superRefine((data, ctx) => refineAwgFields(data, ctx));

export const InterfaceCidrUpdateSchema = z.object({
  ipv4Cidr: cidr4,
  ipv6Cidr: cidr6,
});

export const DualStackInterfaceUpdateSchema = InterfaceUpdateSchema.safeExtend({
  mtu: Ipv6MtuSchema,
});

export type CustomAwgInitType = z.infer<typeof CustomAwgInitSchema>;

export type InterfaceUpdateType = z.infer<typeof InterfaceUpdateSchema>;

export type InterfaceCidrUpdateType = z.infer<typeof InterfaceCidrUpdateSchema>;
