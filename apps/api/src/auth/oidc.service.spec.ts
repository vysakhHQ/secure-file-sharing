import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadAuthConfig } from '../config/auth.config.js';
import { AuthFlowError } from './auth.types.js';
import { OidcService } from './oidc.service.js';

interface MockTokenClaims {
  iss?: string;
  aud?: string;
  sub?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  picture?: string;
  nonce?: string;
  iat?: number;
  exp?: number;
}

function base64urlJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
}

describe('OidcService (real openid-client verification)', () => {
  const rsaKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const wrongKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const publicJwk = rsaKey.publicKey.export({ format: 'jwk' });
  const kid = 'test-key-1';
  const clientId = 'test-client-id';
  const clientSecret = 'test-client-secret';

  let server: Server;
  let issuer: string;
  let redirectUri: string;
  let nextClaims: MockTokenClaims = {};
  let nextSigningKey = rsaKey.privateKey;
  let lastChallenge = '';

  function signIdToken(claims: MockTokenClaims, key = nextSigningKey): string {
    const header = base64urlJson({ alg: 'RS256', typ: 'JWT', kid });
    const payload = base64urlJson(claims);
    const data = `${header}.${payload}`;
    const signature = sign('RSA-SHA256', Buffer.from(data, 'utf8'), key).toString(
      'base64url',
    );
    return `${data}.${signature}`;
  }

  beforeAll(async () => {
    server = createServer((req, res) => {
      const reqUrl = new URL(req.url ?? '/', issuer);
      res.setHeader('Content-Type', 'application/json');

      if (reqUrl.pathname === '/.well-known/openid-configuration') {
        res.end(
          JSON.stringify({
            issuer,
            authorization_endpoint: `${issuer}/auth`,
            token_endpoint: `${issuer}/token`,
            jwks_uri: `${issuer}/jwks`,
            response_types_supported: ['code'],
            subject_types_supported: ['public'],
            id_token_signing_alg_values_supported: ['RS256'],
            code_challenge_methods_supported: ['S256'],
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/jwks') {
        res.end(
          JSON.stringify({
            keys: [{ ...publicJwk, kid, use: 'sig', alg: 'RS256' }],
          }),
        );
        return;
      }

      if (reqUrl.pathname === '/token' && req.method === 'POST') {
        let body = '';
        req.on('data', (chunk: Buffer) => {
          body += chunk.toString('utf8');
        });
        req.on('end', () => {
          const params = new URLSearchParams(body);
          const verifier = params.get('code_verifier') ?? '';
          const computed = createHash('sha256')
            .update(verifier, 'ascii')
            .digest('base64url');
          if (lastChallenge && computed !== lastChallenge) {
            res.statusCode = 400;
            res.end(JSON.stringify({ error: 'invalid_grant' }));
            return;
          }

          const now = Math.floor(Date.now() / 1000);
          const idToken = signIdToken({
            iss: issuer,
            aud: clientId,
            sub: 'google-sub-123',
            email: 'alice@example.com',
            email_verified: true,
            name: 'Alice Example',
            picture: 'https://lh3.googleusercontent.com/a/alice',
            iat: now,
            exp: now + 300,
            ...nextClaims,
          });

          res.end(
            JSON.stringify({
              access_token: 'mock-access-token',
              token_type: 'Bearer',
              expires_in: 300,
              id_token: idToken,
            }),
          );
        });
        return;
      }

      res.statusCode = 404;
      res.end(JSON.stringify({ error: 'not_found' }));
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as AddressInfo;
    issuer = `http://127.0.0.1:${addr.port}`;
    redirectUri = 'http://localhost:5173/api/v1/auth/google/callback';
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve())),
    );
  });

  function createService(): OidcService {
    const config = loadAuthConfig({
      NODE_ENV: 'test',
      WEB_ORIGIN: 'http://localhost:5173',
      GOOGLE_OIDC_ISSUER: issuer,
      GOOGLE_CLIENT_ID: clientId,
      GOOGLE_CLIENT_SECRET: clientSecret,
      GOOGLE_REDIRECT_URI: redirectUri,
    });
    return new OidcService(config, { allowInsecureRequests: true });
  }

  it('generates PKCE S256 request and validates a legitimate ID token', async () => {
    nextSigningKey = rsaKey.privateKey;
    const service = createService();
    const req = await service.createAuthorizationRequest();

    expect(req.authorizationUrl.searchParams.get('code_challenge_method')).toBe(
      'S256',
    );
    expect(req.authorizationUrl.searchParams.get('state')).toBe(req.state);
    expect(req.authorizationUrl.searchParams.get('nonce')).toBe(req.nonce);

    lastChallenge = req.authorizationUrl.searchParams.get('code_challenge') ?? '';
    nextClaims = { nonce: req.nonce };

    const callbackUrl = new URL(redirectUri);
    callbackUrl.searchParams.set('code', 'valid-code');
    callbackUrl.searchParams.set('state', req.state);

    const identity = await service.exchangeAndVerifyCallback({
      callbackUrl,
      expectedState: req.state,
      expectedNonce: req.nonce,
      codeVerifier: req.codeVerifier,
    });

    expect(identity).toEqual({
      sub: 'google-sub-123',
      email: 'alice@example.com',
      emailVerified: true,
      displayName: 'Alice Example',
      avatarUrl: 'https://lh3.googleusercontent.com/a/alice',
    });
  });

  it('rejects ID token signed with an untrusted key', async () => {
    const service = createService();
    const req = await service.createAuthorizationRequest();
    lastChallenge = req.authorizationUrl.searchParams.get('code_challenge') ?? '';
    nextSigningKey = wrongKey.privateKey;
    nextClaims = { nonce: req.nonce };

    const callbackUrl = new URL(redirectUri);
    callbackUrl.searchParams.set('code', 'valid-code');
    callbackUrl.searchParams.set('state', req.state);

    await expect(
      service.exchangeAndVerifyCallback({
        callbackUrl,
        expectedState: req.state,
        expectedNonce: req.nonce,
        codeVerifier: req.codeVerifier,
      }),
    ).rejects.toMatchObject({ code: 'invalid_token' });
    nextSigningKey = rsaKey.privateKey;
  });

  it('rejects invalid issuer, audience, nonce, and state', async () => {
    const service = createService();

    const wrongIssuerReq = await service.createAuthorizationRequest();
    lastChallenge =
      wrongIssuerReq.authorizationUrl.searchParams.get('code_challenge') ?? '';
    nextClaims = { iss: 'https://evil.example', nonce: wrongIssuerReq.nonce };
    const issuerUrl = new URL(redirectUri);
    issuerUrl.searchParams.set('code', 'code');
    issuerUrl.searchParams.set('state', wrongIssuerReq.state);
    await expect(
      service.exchangeAndVerifyCallback({
        callbackUrl: issuerUrl,
        expectedState: wrongIssuerReq.state,
        expectedNonce: wrongIssuerReq.nonce,
        codeVerifier: wrongIssuerReq.codeVerifier,
      }),
    ).rejects.toBeInstanceOf(AuthFlowError);

    const wrongAudReq = await service.createAuthorizationRequest();
    lastChallenge =
      wrongAudReq.authorizationUrl.searchParams.get('code_challenge') ?? '';
    nextClaims = { aud: 'other-client', nonce: wrongAudReq.nonce };
    const audUrl = new URL(redirectUri);
    audUrl.searchParams.set('code', 'code');
    audUrl.searchParams.set('state', wrongAudReq.state);
    await expect(
      service.exchangeAndVerifyCallback({
        callbackUrl: audUrl,
        expectedState: wrongAudReq.state,
        expectedNonce: wrongAudReq.nonce,
        codeVerifier: wrongAudReq.codeVerifier,
      }),
    ).rejects.toMatchObject({ code: 'invalid_token' });

    const wrongNonceReq = await service.createAuthorizationRequest();
    lastChallenge =
      wrongNonceReq.authorizationUrl.searchParams.get('code_challenge') ?? '';
    nextClaims = { nonce: 'mismatched-nonce' };
    const nonceUrl = new URL(redirectUri);
    nonceUrl.searchParams.set('code', 'code');
    nonceUrl.searchParams.set('state', wrongNonceReq.state);
    await expect(
      service.exchangeAndVerifyCallback({
        callbackUrl: nonceUrl,
        expectedState: wrongNonceReq.state,
        expectedNonce: wrongNonceReq.nonce,
        codeVerifier: wrongNonceReq.codeVerifier,
      }),
    ).rejects.toMatchObject({ code: 'invalid_token' });

    const wrongStateReq = await service.createAuthorizationRequest();
    const stateUrl = new URL(redirectUri);
    stateUrl.searchParams.set('code', 'code');
    stateUrl.searchParams.set('state', 'wrong-state');
    await expect(
      service.exchangeAndVerifyCallback({
        callbackUrl: stateUrl,
        expectedState: wrongStateReq.state,
        expectedNonce: wrongStateReq.nonce,
        codeVerifier: wrongStateReq.codeVerifier,
      }),
    ).rejects.toMatchObject({ code: 'invalid_state' });
  });

  it('rejects expired ID tokens', async () => {
    const service = createService();
    const req = await service.createAuthorizationRequest();
    lastChallenge = req.authorizationUrl.searchParams.get('code_challenge') ?? '';
    const past = Math.floor(Date.now() / 1000) - 3600;
    nextClaims = { nonce: req.nonce, iat: past - 300, exp: past };

    const callbackUrl = new URL(redirectUri);
    callbackUrl.searchParams.set('code', 'code');
    callbackUrl.searchParams.set('state', req.state);

    await expect(
      service.exchangeAndVerifyCallback({
        callbackUrl,
        expectedState: req.state,
        expectedNonce: req.nonce,
        codeVerifier: req.codeVerifier,
      }),
    ).rejects.toMatchObject({ code: 'expired_auth' });
  });

  it('drops non-HTTPS avatar URLs', async () => {
    const service = createService();
    const req = await service.createAuthorizationRequest();
    lastChallenge = req.authorizationUrl.searchParams.get('code_challenge') ?? '';
    nextClaims = { nonce: req.nonce, picture: 'http://insecure.example/pic.png' };

    const callbackUrl = new URL(redirectUri);
    callbackUrl.searchParams.set('code', 'code');
    callbackUrl.searchParams.set('state', req.state);

    const identity = await service.exchangeAndVerifyCallback({
      callbackUrl,
      expectedState: req.state,
      expectedNonce: req.nonce,
      codeVerifier: req.codeVerifier,
    });

    expect(identity.avatarUrl).toBeNull();
  });
});
