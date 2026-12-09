export interface PasskeyPrfInput { id: BufferSource; salt: BufferSource; }
export interface WireCredential<T> {
  id: string; rawId: string; type: string; clientExtensionResults: Record<string, never>; response: T;
}
export interface RegistrationWire {
  clientDataJSON: string; attestationObject: string; transports?: string[];
}
export interface AuthenticationWire {
  clientDataJSON: string; authenticatorData: string; signature: string; userHandle?: string;
}
export function readPasskeyPrf(input: PasskeyPrfInput, credentials?: CredentialsContainer): Promise<ArrayBuffer>;
export function registerPasskey(options: PublicKeyCredentialCreationOptionsJSON, credentials?: CredentialsContainer):
  Promise<{ rawId: ArrayBuffer; registration: WireCredential<RegistrationWire> }>;
export function authenticatePasskey(options: PublicKeyCredentialRequestOptionsJSON, credentials?: CredentialsContainer):
  Promise<{ rawId: ArrayBuffer; assertion: WireCredential<AuthenticationWire> }>;
