export const APP_NAME = 'SecureShare';
export const API_PREFIX = 'api/v1';
export const HEALTH_ENDPOINT = `/${API_PREFIX}/health`;

export type ServiceHealthStatus = 'ok' | 'error';
export type DatabaseHealthStatus = 'up' | 'down';

export interface HealthResponse {
  status: ServiceHealthStatus;
  service: string;
  database: DatabaseHealthStatus;
  timestamp: string;
}
