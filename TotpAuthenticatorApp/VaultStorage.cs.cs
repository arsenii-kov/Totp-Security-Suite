using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace TotpAuthenticatorApp
{
    public static class VaultStorage
    {
        private const string VaultFileName = "vault.enc";
        private const int SaltSize = 16;
        private const int NonceSize = 12; // 96 бит для AES-GCM
        private const int TagSize = 16;   // 128 бит Authentication Tag
        private const int KeySize = 32;   // 256 бит AES Key
        private const int Pbkdf2Iterations = 100_000;

        public static bool VaultExists() => File.Exists(VaultFileName);

        public static void SaveVault(List<TotpAccount> accounts, string masterPassword)
        {
            string json = JsonSerializer.Serialize(accounts);
            byte[] plaintext = Encoding.UTF8.GetBytes(json);

            byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
            byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
            byte[] tag = new byte[TagSize];
            byte[] ciphertext = new byte[plaintext.Length];

            using var pbkdf2 = new Rfc2898DeriveBytes(masterPassword, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256);
            byte[] key = pbkdf2.GetBytes(KeySize);

            using var aesGcm = new AesGcm(key, TagSize);
            aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);

            // Формат файла: [16B Salt] + [12B Nonce] + [16B Tag] + [N Bytes Ciphertext]
            using var fs = new FileStream(VaultFileName, FileMode.Create, FileAccess.Write);
            fs.Write(salt, 0, salt.Length);
            fs.Write(nonce, 0, nonce.Length);
            fs.Write(tag, 0, tag.Length);
            fs.Write(ciphertext, 0, ciphertext.Length);
        }

        public static List<TotpAccount> LoadVault(string masterPassword)
        {
            if (!VaultExists()) return new List<TotpAccount>();

            byte[] fileBytes = File.ReadAllBytes(VaultFileName);
            if (fileBytes.Length < SaltSize + NonceSize + TagSize)
                throw new CryptographicException("Файл хранилища поврежден.");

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

            using var pbkdf2 = new Rfc2898DeriveBytes(masterPassword, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256);
            byte[] key = pbkdf2.GetBytes(KeySize);

            byte[] plaintext = new byte[ciphertextSize];
            using var aesGcm = new AesGcm(key, TagSize);

            // Если пароль неверный или данные подделаны, AesGcm выбросит CryptographicException
            aesGcm.Decrypt(nonce, ciphertext, tag, plaintext);

            string json = Encoding.UTF8.GetString(plaintext);
            return JsonSerializer.Deserialize<List<TotpAccount>>(json) ?? new List<TotpAccount>();
        }
    }
}