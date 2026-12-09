export interface VaultKeyPair { publicKey: number[]; privateKey: number[]; }
export interface ProtectedKey { salt: number[]; iv: number[]; blob: number[]; }
export interface SealedRecord { iv: number[]; key: number[]; contents: number[]; }
export function newRecoveryKey(): Uint8Array;
export function newVault(): Promise<VaultKeyPair>;
export function grant(privateKey: number[], secret: BufferSource, purpose: string): Promise<ProtectedKey>;
export function unlock(entry: ProtectedKey, secret: BufferSource, purpose: string): Promise<number[]>;
export function seal(publicKey: number[], recordId: string, message: string): Promise<SealedRecord>;
export function read(privateKey: number[], recordId: string, row: SealedRecord): Promise<string>;
