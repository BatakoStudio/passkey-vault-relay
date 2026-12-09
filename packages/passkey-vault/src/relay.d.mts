export interface RelayRequest {
  token?: string;
  body?: unknown;
  method?: string;
}
export function createRelayClient(base?: string | URL, send?: typeof fetch):
  <T = unknown>(path: string, request?: RelayRequest) => Promise<T>;
