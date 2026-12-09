import type { ProtectedKey, SealedRecord } from "./crypto.mjs";
export interface VaultPublicVersion { keyId: string; publicKey: number[]; }
export interface VaultVersion extends VaultPublicVersion { privateKey: number[]; }
export interface VaultRecord { version: 1; keyId: string; sealed: SealedRecord; }
export interface RecoveryBackup extends VaultPublicVersion { version: 1; protectedKey: ProtectedKey; }
export function createVaultVersion(): Promise<VaultVersion>;
export function prepareVaultRotation(previous: VaultPublicVersion): Promise<{ previousKeyId: string; next: VaultVersion }>;
export function encryptVaultRecord(vault: VaultPublicVersion, recordId: string, plaintext: string): Promise<VaultRecord>;
export function decryptVaultRecord(vault: VaultVersion, recordId: string, record: VaultRecord): Promise<string>;
export function createRecoveryBackup(vault: VaultVersion, recoveryKey: BufferSource): Promise<RecoveryBackup>;
export function restoreRecoveryBackup(backup: RecoveryBackup, recoveryKey: BufferSource): Promise<VaultVersion>;
