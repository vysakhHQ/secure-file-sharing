import { Inject, Injectable, Optional } from '@nestjs/common';
import { createRemoteJWKSet, errors as joseErrors, jwtVerify } from 'jose';
import * as client from 'openid-client';
import {
  AUTH_CONFIG,
  type AuthConfig,
  type GoogleOidcConfig,
} from '../config/auth.config.js';
import { AuthFlowError, type OidcVerifiedIdentity } from './auth.types.js';
import { timingSafeEqualStrings } from './crypto.util.js';

export const OIDC_SERVICE_OPTIONS = Symbol('OIDC_SERVICE_OPTIONS');

export interface OidcAuthorizationRequest {
  authorizationUrl: URL;
  state: string;
  nonce: string;
  codeVerifier: string;
}

export interface OidcCallbackParams {
  callbackUrl: URL;
  expectedState: string;
  expectedNonce: string;
  codeVerifier: string;
}

export interface OidcServiceOptions {
  /**
   * For local unit/integration tests against an ephemeral HTTP mock issuer only.
   * Never enabled by environment variables in production code.
   */
  allowInsecureRequests?: boolean;
}

function sanitizeAvatarUrl(raw: unknown): string | null {
  if (typeof raw !== 'string' || raw.length === 0 || raw.length > 2048) {
    return null;
  }
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' ? parsed.toString() : null;
  } catch {
    return null;
  }
}

function collectErrorText(error: unknown): { code: string; message: string } {
  const parts: string[] = [];
  const codes: string[] = [];
  let current: unknown = error;
  for (let depth = 0; depth < 3 && current; depth++) {
    if (current instanceof Error) {
      parts.push(current.message.toLowerCase());
      if (
        'code' in current &&
        typeof current.code === 'string'
      ) {
        codes.push(current.code.toLowerCase());
      }
      current = 'cause' in current ? current.cause : null;
    } else if (typeof current === 'object') {
      if ('code' in current && typeof current.code === 'string') {
        codes.push(current.code.toLowerCase());
      }
      if ('message' in current && typeof current.message === 'string') {
        parts.push(current.message.toLowerCase());
      }
      current = 'cause' in current ? current.cause : null;
    } else {
      break;
    }
  }
  return { code: codes.join(' '), message: parts.join(' ') };
}

function mapOidcError(error: unknown): AuthFlowError {
  if (error instanceof AuthFlowError) {
    return error;
  }

  if (error instanceof joseErrors.JWTExpired) {
    return new AuthFlowError('expired_auth', 'OIDC token has expired.');
  }

  const { code, message } = collectErrorText(error);

  if (message.includes('state') || code.includes('state')) {
    return new AuthFlowError('invalid_state', 'OIDC state validation failed.');
  }

  if (
    message.includes('expir') ||
    message.includes('timestamp') ||
    message.includes('"exp"') ||
    code.includes('expired') ||
    code.includes('timestamp')
  ) {
    return new AuthFlowError('expired_auth', 'OIDC token has expired.');
  }

  return new AuthFlowError('invalid_token', 'OIDC token validation failed.');
}

@Injectable()
export class OidcService {
  private configurationPromise: Promise<client.Configuration> | null = null;
  private jwksByUri = new Map<string, ReturnType<typeof createRemoteJWKSet>>();
  private readonly allowInsecureRequests: boolean;

  constructor(
    @Inject(AUTH_CONFIG) private readonly config: AuthConfig,
    @Optional()
    @Inject(OIDC_SERVICE_OPTIONS)
    options?: OidcServiceOptions,
  ) {
    this.allowInsecureRequests = options?.allowInsecureRequests === true;
  }

  isConfigured(): boolean {
    return this.config.google !== null;
  }

  private requireGoogleConfig(): GoogleOidcConfig {
    if (!this.config.google) {
      throw new AuthFlowError(
        'auth_unavailable',
        'Google OIDC authentication is not configured.',
      );
    }
    return this.config.google;
  }

  private getConfiguration(): Promise<client.Configuration> {
    const google = this.requireGoogleConfig();
    if (!this.configurationPromise) {
      const discoveryOptions = this.allowInsecureRequests
        ? { execute: [client.allowInsecureRequests] }
        : undefined;

      this.configurationPromise = client
        .discovery(
          new URL(google.issuer),
          google.clientId,
          google.clientSecret,
          undefined,
          discoveryOptions,
        )
        .catch((error: unknown) => {
          this.configurationPromise = null;
          throw error;
        });
    }
    return this.configurationPromise;
  }

  async createAuthorizationRequest(): Promise<OidcAuthorizationRequest> {
    const google = this.requireGoogleConfig();
    const oidcConfig = await this.getConfiguration();

    const state = client.randomState();
    const nonce = client.randomNonce();
    const codeVerifier = client.randomPKCECodeVerifier();
    const codeChallenge = await client.calculatePKCECodeChallenge(codeVerifier);

    const authorizationUrl = client.buildAuthorizationUrl(oidcConfig, {
      redirect_uri: google.redirectUri,
      scope: 'openid email profile',
      code_challenge: codeChallenge,
      code_challenge_method: 'S256',
      state,
      nonce,
    });

    return {
      authorizationUrl,
      state,
      nonce,
      codeVerifier,
    };
  }

  private getJwks(jwksUri: string): ReturnType<typeof createRemoteJWKSet> {
    const parsed = new URL(jwksUri);
    if (!this.allowInsecureRequests && parsed.protocol !== 'https:') {
      throw new AuthFlowError('invalid_token', 'JWKS URI must use HTTPS.');
    }
    let jwks = this.jwksByUri.get(parsed.href);
    if (!jwks) {
      jwks = createRemoteJWKSet(parsed);
      this.jwksByUri.set(parsed.href, jwks);
    }
    return jwks;
  }

  async exchangeAndVerifyCallback(
    params: OidcCallbackParams,
  ): Promise<OidcVerifiedIdentity> {
    const google = this.requireGoogleConfig();
    const returnedState = params.callbackUrl.searchParams.get('state');
    if (
      !returnedState ||
      !timingSafeEqualStrings(returnedState, params.expectedState)
    ) {
      throw new AuthFlowError('invalid_state', 'OIDC state validation failed.');
    }

    const oidcConfig = await this.getConfiguration();

    let tokens: client.TokenEndpointResponse & client.TokenEndpointResponseHelpers;
    try {
      tokens = await client.authorizationCodeGrant(
        oidcConfig,
        params.callbackUrl,
        {
          pkceCodeVerifier: params.codeVerifier,
          expectedState: params.expectedState,
          expectedNonce: params.expectedNonce,
          idTokenExpected: true,
        },
      );
    } catch (error: unknown) {
      throw mapOidcError(error);
    }

    const idToken = tokens.id_token;
    if (!idToken) {
      throw new AuthFlowError('invalid_token', 'ID token is missing.');
    }

    const metadata = oidcConfig.serverMetadata();
    if (!metadata.jwks_uri || !metadata.issuer) {
      throw new AuthFlowError(
        'invalid_token',
        'OIDC provider metadata is incomplete.',
      );
    }

    let claims: Record<string, unknown>;
    try {
      const verified = await jwtVerify(idToken, this.getJwks(metadata.jwks_uri), {
        issuer: metadata.issuer,
        audience: google.clientId,
        algorithms: ['RS256', 'ES256'],
        clockTolerance: 5,
      });
      claims = verified.payload;
    } catch (error: unknown) {
      throw mapOidcError(error);
    }

    if (
      typeof claims.nonce !== 'string' ||
      !timingSafeEqualStrings(claims.nonce, params.expectedNonce)
    ) {
      throw new AuthFlowError('invalid_token', 'ID token nonce mismatch.');
    }

    const sub = typeof claims.sub === 'string' ? claims.sub.trim() : '';
    const email = typeof claims.email === 'string' ? claims.email.trim() : '';
    const emailVerified = claims.email_verified === true;

    if (!sub) {
      throw new AuthFlowError('invalid_token', 'ID token subject claim is missing.');
    }

    if (!email) {
      throw new AuthFlowError('invalid_token', 'ID token email claim is missing.');
    }

    const rawName = typeof claims.name === 'string' ? claims.name.trim() : '';
    const displayName = (rawName || email.split('@')[0] || email).slice(0, 200);

    return {
      sub,
      email,
      emailVerified,
      displayName,
      avatarUrl: sanitizeAvatarUrl(claims.picture),
    };
  }
}
