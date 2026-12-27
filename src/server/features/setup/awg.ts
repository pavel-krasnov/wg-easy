import {
  CustomAwgInitSchema,
  OPTIONAL_AWG_INIT_FIELDS,
  type CustomAwgInitType,
} from '#shared/contracts/interface';

export const AWG_INIT_ENV_MAP = {
  jC: 'INIT_AWG_JC',
  jMin: 'INIT_AWG_JMIN',
  jMax: 'INIT_AWG_JMAX',
  s1: 'INIT_AWG_S1',
  s2: 'INIT_AWG_S2',
  s3: 'INIT_AWG_S3',
  s4: 'INIT_AWG_S4',
  h1: 'INIT_AWG_H1',
  h2: 'INIT_AWG_H2',
  h3: 'INIT_AWG_H3',
  h4: 'INIT_AWG_H4',
  i1: 'INIT_AWG_I1',
  i2: 'INIT_AWG_I2',
  i3: 'INIT_AWG_I3',
  i4: 'INIT_AWG_I4',
  i5: 'INIT_AWG_I5',
  headerProtectionKey: 'INIT_AWG_HEADER_PROTECTION_KEY',
  randomTrailers: 'INIT_AWG_RANDOM_TRAILERS',
  contentPaddingAddition: 'INIT_AWG_CONTENT_PADDING_ADDITION',
  rekeyAfterTime: 'INIT_AWG_REKEY_AFTER_TIME',
  rekeyTimeout: 'INIT_AWG_REKEY_TIMEOUT',
  rejectAfterTime: 'INIT_AWG_REJECT_AFTER_TIME',
  keepaliveTimeout: 'INIT_AWG_KEEPALIVE_TIMEOUT',
  maxHandshakeAttempts: 'INIT_AWG_MAX_HANDSHAKE_ATTEMPTS',
  disableCookies: 'INIT_AWG_DISABLE_COOKIES',
} as const satisfies Record<keyof CustomAwgInitType, string>;

const INTEGER_FIELDS = ['jC', 'jMin', 'jMax', 's1', 's2', 's3', 's4'] as const;

const BOOLEAN_FIELDS = ['randomTrailers', 'disableCookies'] as const;

const STRING_FIELDS = [
  'h1',
  'h2',
  'h3',
  'h4',
  'headerProtectionKey',
  'contentPaddingAddition',
  'rekeyAfterTime',
  'rekeyTimeout',
  'rejectAfterTime',
  'keepaliveTimeout',
  'maxHandshakeAttempts',
] as const;

const ISSUE_MESSAGES: Record<string, string> = {
  'validation.messages.required': 'is required',
  'validation.messages.validNumberRange':
    'must be a valid number or number range',
  'validation.interface.headerProtectionJunkSize':
    'must be at least 12 when INIT_AWG_HEADER_PROTECTION_KEY is set',
  'validation.interface.jMinMax': 'must be less than or equal to INIT_AWG_JMAX',
  'validation.keyMalformed': 'must be a canonical 32-byte base64 encoded key',
  'validation.stringMalformed':
    'contains disallowed value or control characters',
};

function parseEnvInteger(raw: string | undefined): number | string | null {
  if (raw === undefined) {
    return null;
  }
  const trimmed = raw.trim();
  if (!/^-?\d+$/.test(trimmed)) {
    return raw;
  }
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) ? parsed : raw;
}

function parseEnvBoolean(raw: string | undefined): boolean | string | null {
  if (raw === undefined) {
    return null;
  }
  const normalized = raw.trim().toLowerCase();
  if (normalized === 'true' || normalized === 'on') {
    return true;
  }
  if (normalized === 'false' || normalized === 'off') {
    return false;
  }
  return raw;
}

function parseEnvString(raw: string | undefined): string | null {
  if (raw === undefined) {
    return null;
  }
  return raw;
}

function formatIssueMessage(message: string) {
  return ISSUE_MESSAGES[message] ?? message;
}

/**
 * Parses and validates custom AmneziaWG 3.1 initialization environment
 * variables through the shared `CustomAwgInitSchema` (which reuses the same
 * field schemas and cross-field refinements as `InterfaceUpdateSchema`).
 *
 * Secret values are never echoed in thrown error messages.
 */
export function parseCustomAwgConfig(
  env: NodeJS.ProcessEnv
): CustomAwgInitType {
  const input: Record<string, unknown> = {};
  const extraErrors: string[] = [];

  for (const field of INTEGER_FIELDS) {
    input[field] = parseEnvInteger(env[AWG_INIT_ENV_MAP[field]]);
  }

  for (const field of BOOLEAN_FIELDS) {
    input[field] = parseEnvBoolean(env[AWG_INIT_ENV_MAP[field]]);
  }

  for (const field of STRING_FIELDS) {
    input[field] = parseEnvString(env[AWG_INIT_ENV_MAP[field]]);
  }

  for (const field of OPTIONAL_AWG_INIT_FIELDS) {
    const envName = AWG_INIT_ENV_MAP[field];
    const raw = env[envName];
    if (raw === undefined) {
      input[field] = null;
    } else if (raw.trim() === '') {
      extraErrors.push(
        `${envName}: must not be empty when set (omit it to leave it unset)`
      );
      input[field] = null;
    } else {
      input[field] = raw;
    }
  }

  const parsed = CustomAwgInitSchema.safeParse(input);
  if (!parsed.success || extraErrors.length > 0) {
    const schemaErrors = parsed.success
      ? []
      : parsed.error.issues.map((issue) => {
          const field = issue.path[0] as keyof CustomAwgInitType | undefined;
          const envName = field ? AWG_INIT_ENV_MAP[field] : 'INIT_AWG_CUSTOM';
          return `${envName}: ${formatIssueMessage(issue.message)}`;
        });
    const details = [...extraErrors, ...schemaErrors].join('; ');
    throw new Error(`Invalid custom AmneziaWG initialization: ${details}`);
  }

  return parsed.data;
}
