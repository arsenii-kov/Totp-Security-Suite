using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace TotpAuthenticatorApp
{
    public sealed class VaultMetadata
    {
        public string FileName { get; init; } = string.Empty;
        public long FileSizeBytes { get; init; }
        public int CiphertextBytes { get; init; }
        public string CipherAlgorithm { get; init; } = "AES-256-GCM (AEAD)";
        public string KdfAlgorithm { get; init; } = "PBKDF2-HMAC-SHA256";
        public int Iterations { get; init; }
        public int SaltSize { get; init; }
        public int NonceSize { get; init; }
        public int TagSize { get; init; }
        public DateTime LastModifiedLocal { get; init; }
    }

    public static class VaultStorage
    {
        private const string VaultFileName = "vault.enc";
        public const int SaltSize = 16;
        public const int NonceSize = 12; // 96 bitów dla AES-GCM
        public const int TagSize = 16;   // 128 bitów Authentication Tag
        public const int KeySize = 32;   // 256 bitów AES Key
        public const int Pbkdf2Iterations = 600_000; // Rekomendacja OWASP dla PBKDF2-HMAC-SHA256

        public static bool VaultExists() => File.Exists(VaultFileName);

        public static VaultMetadata? GetVaultMetadata()
        {
            if (!VaultExists()) return null;
            var fi = new FileInfo(VaultFileName);
            int headerSize = SaltSize + NonceSize + TagSize;
            return new VaultMetadata
            {
                FileName = fi.Name,
                FileSizeBytes = fi.Length,
                CiphertextBytes = (int)Math.Max(0, fi.Length - headerSize),
                Iterations = Pbkdf2Iterations,
                SaltSize = SaltSize,
                NonceSize = NonceSize,
                TagSize = TagSize,
                LastModifiedLocal = fi.LastWriteTime
            };
        }

        public static void SaveVault(List<TotpAccount> accounts, string masterPassword)
        {
            string json = JsonSerializer.Serialize(accounts);
            byte[] plaintext = Encoding.UTF8.GetBytes(json);

            byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
            byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
            byte[] tag = new byte[TagSize];
            byte[] ciphertext = new byte[plaintext.Length];

            byte[] key = Rfc2898DeriveBytes.Pbkdf2(
                masterPassword,
                salt,
                Pbkdf2Iterations,
                HashAlgorithmName.SHA256,
                KeySize);

            try
            {
                using var aesGcm = new AesGcm(key, TagSize);
                aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);

                using var fs = new FileStream(VaultFileName, FileMode.Create, FileAccess.Write);
                fs.Write(salt, 0, salt.Length);
                fs.Write(nonce, 0, nonce.Length);
                fs.Write(tag, 0, tag.Length);
                fs.Write(ciphertext, 0, ciphertext.Length);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }

        public static List<TotpAccount> LoadVault(string masterPassword)
        {
            if (!VaultExists()) return new List<TotpAccount>();

            byte[] fileBytes = File.ReadAllBytes(VaultFileName);
            if (fileBytes.Length < SaltSize + NonceSize + TagSize)
                throw new CryptographicException("Plik magazynu jest uszkodzony.");

            int offset = 0;
            byte[] salt = new byte[SaltSize];
            Array.Copy(fileBytes, offset, salt, 0, SaltSize);
            offset += SaltSize;

            byte[] nonce = new byte[NonceSize];
            Array.Copy(fileBytes, offset, nonce, 0, NonceSize);
            offset += NonceSize;

            byte[] tag = new byte[TagSize];
            Array.Copy(fileBytes, offset, tag, 0, TagSize);
            offset += TagSize;

            int ciphertextSize = fileBytes.Length - offset;
            byte[] ciphertext = new byte[ciphertextSize];
            Array.Copy(fileBytes, offset, ciphertext, 0, ciphertextSize);

            byte[] key = Rfc2898DeriveBytes.Pbkdf2(
                masterPassword,
                salt,
                Pbkdf2Iterations,
                HashAlgorithmName.SHA256,
                KeySize);

            byte[] plaintext = new byte[ciphertextSize];
            try
            {
                using var aesGcm = new AesGcm(key, TagSize);
                aesGcm.Decrypt(nonce, ciphertext, tag, plaintext);

                string json = Encoding.UTF8.GetString(plaintext);
                return JsonSerializer.Deserialize<List<TotpAccount>>(json) ?? new List<TotpAccount>();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(key);
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }
}
