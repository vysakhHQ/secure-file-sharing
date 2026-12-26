import { API_PREFIX } from './health.js';

export const AUTH_ENDPOINTS = {
  google: `/${API_PREFIX}/auth/google`,
  googleCallback: `/${API_PREFIX}/auth/google/callback`,
  logout: `/${API_PREFIX}/auth/logout`,
  me: `/${API_PREFIX}/auth/me`,
  csrf: `/${API_PREFIX}/auth/csrf`,
} as const;

export const CSRF_HEADER_NAME = 'x-csrf-token';

export type AuthErrorCode =
  | 'access_denied'
  | 'invalid_request'
  | 'invalid_state'
  | 'expired_auth'
  | 'invalid_token'
  | 'unverified_email'
  | 'account_inactive'
  | 'account_conflict'
  | 'auth_unavailable'
  | 'auth_failed';

export const AUTH_ERROR_MESSAGES: Record<AuthErrorCode, string> = {
  access_denied: 'Google sign-in was cancelled or denied.',
  invalid_request: 'The authentication response was invalid.',
  invalid_state: 'Sign-in verification failed. Please try again.',
  expired_auth: 'Your sign-in attempt expired. Please try again.',
  invalid_token: 'Google identity verification failed. Please try again.',
  unverified_email: 'A verified Google email address is required to sign in.',
  account_inactive: 'This account is currently disabled.',
  account_conflict:
    'An account with this email already exists and cannot be linked automatically.',
  auth_unavailable: 'Google sign-in is not configured on this server.',
  auth_failed: 'Sign-in failed. Please try again.',
};

export function isAuthErrorCode(value: string): value is AuthErrorCode {
  return value in AUTH_ERROR_MESSAGES;
}

export interface AuthUser {
  id: string;
  email: string;
  displayName: string;
  avatarUrl: string | null;
  createdAt: string;
  lastLoginAt: string | null;
}

export interface AuthMeResponse {
  user: AuthUser;
}

export interface CsrfTokenResponse {
  csrfToken: string;
}

export interface LogoutResponse {
  status: 'ok';
}
