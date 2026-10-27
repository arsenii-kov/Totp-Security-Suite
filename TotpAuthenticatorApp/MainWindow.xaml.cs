using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace TotpAuthenticatorApp
{
    public partial class MainWindow : Window
    {
        private readonly DispatcherTimer _timer;
        private string? _masterPassword;
        private ObservableCollection<TotpAccount> _accounts = new();

        public MainWindow()
        {
            InitializeComponent();

            ListAccounts.ItemsSource = _accounts;

            // Проверяем, существует ли файл хранилища
            if (!VaultStorage.VaultExists())
            {
                LblLockSubtext.Text = "Tworzysz nowy magazyn kluczy! Wprowadź silne hasło główne (Master Password), którym zaszyfrujemy bazę (AES-256-GCM):";
                BtnUnlock.Content = "Utwórz Magazyn";
            }

            _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _timer.Tick += Timer_Tick;

            TxtNewSecret.Text = TotpEngine.GenerateSecret(20);
        }

        private void Timer_Tick(object? sender, EventArgs e)
        {
            UpdateAllTotpCodes();
        }

        private void UpdateAllTotpCodes()
        {
            long unixSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            int remaining = 30 - (int)(unixSeconds % 30);

            LblGlobalCountdown.Text = $"{remaining}s";
            PbGlobalTimer.Value = remaining;

            PbGlobalTimer.Foreground = remaining <= 5
                ? new SolidColorBrush(Color.FromRgb(239, 68, 68))
                : new SolidColorBrush(Color.FromRgb(245, 158, 11));

            long currentStep = unixSeconds / 30;
            foreach (var acc in _accounts)
            {
                try
                {
                    string raw = TotpEngine.ComputeTotp(acc.SecretKey, currentStep);
                    acc.CurrentCode = raw.Length == 6 ? $"{raw[..3]} {raw[3..]}" : raw;
                }
                catch
                {
                    acc.CurrentCode = "ERROR";
                }
            }
        }

        private void BtnUnlock_Click(object sender, RoutedEventArgs e)
        {
            string pass = TxtMasterPassword.Password;
            if (string.IsNullOrWhiteSpace(pass))
            {
                ShowLockError("Hasło nie może być puste!");
                return;
            }

            try
            {
                if (VaultStorage.VaultExists())
                {
                    // Дешифруем хранилище
                    var loaded = VaultStorage.LoadVault(pass);
                    _accounts = new ObservableCollection<TotpAccount>(loaded);
                    ListAccounts.ItemsSource = _accounts;
                }
                else
                {
                    // Первый запуск: создаем пустое хранилище и сохраняем
                    _accounts = new ObservableCollection<TotpAccount>
                    {
                        new TotpAccount { Issuer = "GitHub", AccountName = "developer@edu.pl", SecretKey = TotpEngine.GenerateSecret(20) },
                        new TotpAccount { Issuer = "Google", AccountName = "student@gmail.com", SecretKey = TotpEngine.GenerateSecret(20) }
                    };
                    ListAccounts.ItemsSource = _accounts;
                    VaultStorage.SaveVault(new List<TotpAccount>(_accounts), pass);
                }

                _masterPassword = pass;
                GridLockScreen.Visibility = Visibility.Collapsed;
                GridMainDashboard.Visibility = Visibility.Visible;
                LblLockError.Visibility = Visibility.Collapsed;

                UpdateAllTotpCodes();
                _timer.Start();
                RefreshQrPreview();
            }
            catch (CryptographicException)
            {
                ShowLockError("✕ Błąd: Niepoprawne hasło lub integralność pliku naruszona!");
            }
            catch (Exception ex)
            {
                ShowLockError($"✕ Błąd: {ex.Message}");
            }
        }

        private void ShowLockError(string msg)
        {
            LblLockError.Text = msg;
            LblLockError.Visibility = Visibility.Visible;
            TxtMasterPassword.SelectAll();
            TxtMasterPassword.Focus();
        }

        private void TxtMasterPassword_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                BtnUnlock_Click(sender, e);
            }
        }

        private void BtnLock_Click(object sender, RoutedEventArgs e)
        {
            _timer.Stop();
            _masterPassword = null;
            TxtMasterPassword.Clear();
            _accounts.Clear();

            GridMainDashboard.Visibility = Visibility.Collapsed;
            GridLockScreen.Visibility = Visibility.Visible;
            LblLockError.Visibility = Visibility.Collapsed;
        }

        private void BtnGenerateSecret_Click(object sender, RoutedEventArgs e)
        {
            TxtNewSecret.Text = TotpEngine.GenerateSecret(20);
        }

        private void TxtNewSecret_TextChanged(object sender, TextChangedEventArgs e)
        {
            RefreshQrPreview();
        }

        private void RefreshQrPreview()
        {
            try
            {
                string secret = TxtNewSecret.Text.Trim();
                string issuer = string.IsNullOrWhiteSpace(TxtNewIssuer.Text) ? "App" : TxtNewIssuer.Text.Trim();
                string account = string.IsNullOrWhiteSpace(TxtNewAccount.Text) ? "User" : TxtNewAccount.Text.Trim();

                if (!string.IsNullOrEmpty(secret))
                {
                    ImgAccountQr.Source = TotpEngine.GenerateQrCodeImage(issuer, account, secret);
                }
            }
            catch
            {
                ImgAccountQr.Source = null;
            }
        }

        private void BtnSaveAccount_Click(object sender, RoutedEventArgs e)
        {
            string issuer = TxtNewIssuer.Text.Trim();
            string account = TxtNewAccount.Text.Trim();
            string secret = TxtNewSecret.Text.Trim();

            if (string.IsNullOrEmpty(issuer) || string.IsNullOrEmpty(secret))
            {
                MessageBox.Show("Podaj nazwę serwisu i klucz sekretny!", "Uwaga", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            var newAcc = new TotpAccount
            {
                Issuer = issuer,
                AccountName = account,
                SecretKey = secret
            };

            _accounts.Add(newAcc);
            UpdateAllTotpCodes();

            if (!string.IsNullOrEmpty(_masterPassword))
            {
                VaultStorage.SaveVault(new List<TotpAccount>(_accounts), _masterPassword);
            }

            TxtNewSecret.Text = TotpEngine.GenerateSecret(20);
            MessageBox.Show("Konto zostało pomyślnie dodane i zaszyfrowane w magazynie!", "Sukces", MessageBoxButton.OK, MessageBoxImage.Information);
        }

        private void BtnDeleteAccount_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is TotpAccount acc)
            {
                var res = MessageBox.Show($"Czy na pewno chcesz usunąć konto {acc.Issuer} ({acc.AccountName})?", "Potwierdzenie", MessageBoxButton.YesNo, MessageBoxImage.Question);
                if (res == MessageBoxResult.Yes)
                {
                    _accounts.Remove(acc);
                    if (!string.IsNullOrEmpty(_masterPassword))
                    {
                        VaultStorage.SaveVault(new List<TotpAccount>(_accounts), _masterPassword);
                    }
                }
            }
        }

        private void ListAccounts_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (ListAccounts.SelectedItem is TotpAccount selected)
            {
                string raw = selected.CurrentCode.Replace(" ", "");
                if (raw.Length == 6)
                {
                    Clipboard.SetText(raw);
                }
            }
        }
    }
}