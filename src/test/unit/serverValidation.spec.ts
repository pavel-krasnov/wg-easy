import { describe, expect, test, vi } from 'vitest';
import { getValidatedQuery, readValidatedBody } from 'nuxt/server';

import { requestEvent } from '../helpers/request';

import { getValidatedRouterParams, validateZod } from '#server/http/validation';
import { ClientGetSchema, ClientQuerySchema } from '#shared/contracts/client';
import {
  DualStackInterfaceUpdateSchema,
  InterfaceUpdateSchema,
} from '#shared/contracts/interface';
import { UserLoginSchema } from '#shared/contracts/user';

vi.mock('#server/http/translation', () => ({
  useRequestTranslation: async () => () => 'Translated validation message',
}));

const validationError = {
  status: 400,
  statusText: 'Validation Error',
  message: 'Translated validation message',
};

function clientRequest(clientId: string) {
  const event = requestEvent(`https://vpn.example/api/client/${clientId}`);
  event.context.params = { clientId };
  return event;
}

describe('request validation', () => {
  test('accepts an encoded client ID after decoding and schema coercion', async () => {
    const event = clientRequest('%31');
    await expect(
      getValidatedRouterParams(event, validateZod(ClientGetSchema, event))
    ).resolves.toEqual({ clientId: 1 });
  });

  test.each(['bad', '%2F', '%2531'])(
    'rejects invalid or double-encoded client ID %s with a translated error',
    async (clientId) => {
      const event = clientRequest(clientId);
      await expect(
        getValidatedRouterParams(event, validateZod(ClientGetSchema, event))
      ).rejects.toMatchObject(validationError);
    }
  );

  test.each(['%', '%FF'])(
    'reports malformed escape or UTF-8 input %s as a client error',
    async (clientId) => {
      const event = clientRequest(clientId);
      await expect(
        getValidatedRouterParams(event, validateZod(ClientGetSchema, event))
      ).rejects.toMatchObject({
        status: 400,
        statusText: 'Validation Error',
        message: 'Malformed route parameter encoding',
      });
    }
  );

  test('preserves translated login validation through body parsing', async () => {
    const event = requestEvent('https://vpn.example/api/auth/password', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        username: 'admin',
        password: '',
        remember: false,
      }),
    });
    await expect(
      readValidatedBody(event, validateZod(UserLoginSchema, event))
    ).rejects.toMatchObject(validationError);
  });

  test('preserves translated pagination validation through query parsing', async () => {
    const event = requestEvent('https://vpn.example/api/client?page=0');
    await expect(
      getValidatedQuery(event, validateZod(ClientQuerySchema, event))
    ).rejects.toMatchObject(validationError);
  });

  describe.each([
    ['InterfaceUpdateSchema', InterfaceUpdateSchema],
    ['DualStackInterfaceUpdateSchema', DualStackInterfaceUpdateSchema],
  ])('validates AmneziaWG header protection via %s', (_name, schema) => {
    const interfaceBody = {
      device: 'eth0',
      port: 51820,
      mtu: 1420,
      routingTable: 'auto',
      jC: 7,
      jMin: 10,
      jMax: 1000,
      s1: 12,
      s2: 12,
      s3: 12,
      s4: 12,
      h1: '1',
      h2: '2',
      h3: '3',
      h4: '4',
      i1: null,
      i2: null,
      i3: null,
      i4: null,
      i5: null,
      headerProtectionKey: 'JPJ2DWzJbwrRkY6cPbZaJasL6bHQOM6J2Ollx4D/OHU=',
      contentPaddingAddition: null,
      rekeyAfterTime: null,
      rekeyTimeout: null,
      rejectAfterTime: null,
      keepaliveTimeout: null,
      maxHandshakeAttempts: null,
      randomTrailers: null,
      disableCookies: null,
      enabled: true,
      firewallEnabled: false,
    };

    test('accepts H1=1, H2=2, H3=3, H4=4 with headerProtectionKey set', async () => {
      const event = requestEvent('https://vpn.example/api/admin/interface', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(interfaceBody),
      });
      await expect(
        readValidatedBody(event, validateZod(schema, event))
      ).resolves.toMatchObject({ h1: '1', h2: '2', h3: '3', h4: '4' });
    });

    test('rejects H1=1, H2=2, H3=3, H4=4 without headerProtectionKey', async () => {
      const event = requestEvent('https://vpn.example/api/admin/interface', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          ...interfaceBody,
          headerProtectionKey: null,
        }),
      });
      await expect(
        readValidatedBody(event, validateZod(schema, event))
      ).rejects.toMatchObject({
        status: 400,
        statusText: 'Validation Error',
      });
    });
  });
});
