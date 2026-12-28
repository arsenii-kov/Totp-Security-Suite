using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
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
        private readonly DispatcherTimer _toastTimer;
        private string? _masterPassword;
        private ObservableCollection<TotpAccount> _accounts = new();
        private TotpAccount? _qrModalAccount;
        private bool _isModalSecretVisible;

        public MainWindow()
        {
            InitializeComponent();

            ListAccounts.ItemsSource = _accounts;
            UpdateLockScreenMode();

            _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            _timer.Tick += Timer_Tick;

            _toastTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
            _toastTimer.Tick += (_, _) =>
            {
                BorderToast.Visibility = Visibility.Collapsed;
                _toastTimer.Stop();
            };

            TxtNewSecret.Text = TotpEngine.GenerateSecret(20);
        }

        private void UpdateLockScreenMode()
        {
            if (VaultStorage.VaultExists())
            {
                LblLockSubtext.Text = "Wprowadź hasło główne (Master Password), aby odszyfrować magazyn kluczy (AES-256-GCM):";
                BtnUnlock.Content = "Odblokuj Magazyn";
                PanelPasswordStrength.Visibility = Visibility.Collapsed;
            }
            else
            {
                LblLockSubtext.Text = "Tworzysz nowy magazyn kluczy! Wprowadź silne hasło główne (Master Password), którym zaszyfrujemy bazę (AES-256-GCM):";
                BtnUnlock.Content = "Utwórz Magazyn";
                PanelPasswordStrength.Visibility = Visibility.Visible;
                UpdatePasswordStrengthIndicator(TxtMasterPassword.Password);
            }
        }

        private void TxtMasterPassword_PasswordChanged(object sender, RoutedEventArgs e)
        {
            if (!VaultStorage.VaultExists())
            {
                UpdatePasswordStrengthIndicator(TxtMasterPassword.Password);
            }
        }

        private void UpdatePasswordStrengthIndicator(string password)
        {
            if (string.IsNullOrEmpty(password))
            {
                PbPasswordStrength.Value = 0;
                LblPasswordStrength.Text = "Brak";
                LblPasswordStrength.Foreground = new SolidColorBrush(Color.FromRgb(148, 163, 184));
                return;
            }

            int score = 0;
            if (password.Length >= 8) score += 25;
            if (password.Length >= 12) score += 20;
            if (password.Any(char.IsLower)) score += 10;
            if (password.Any(char.IsUpper)) score += 15;
            if (password.Any(char.IsDigit)) score += 15;
            if (password.Any(c => !char.IsLetterOrDigit(c))) score += 15;

            PbPasswordStrength.Value = Math.Min(100, score);

            if (score < 40)
            {
                LblPasswordStrength.Text = "Słabe";
                var brush = new SolidColorBrush(Color.FromRgb(239, 68, 68));
                PbPasswordStrength.Foreground = brush;
                LblPasswordStrength.Foreground = brush;
            }
            else if (score < 70)
            {
                LblPasswordStrength.Text = "Średnie";
                var brush = new SolidColorBrush(Color.FromRgb(245, 158, 11));
                PbPasswordStrength.Foreground = brush;
                LblPasswordStrength.Foreground = brush;
            }
            else
            {
                LblPasswordStrength.Text = score >= 90 ? "Bardzo silne" : "Silne";
                var brush = new SolidColorBrush(Color.FromRgb(74, 222, 128));
                PbPasswordStrength.Foreground = brush;
                LblPasswordStrength.Foreground = brush;
            }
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

            UpdateCryptoInspector();
        }

        private void UpdateCryptoInspector()
        {
            var selected = ListAccounts.SelectedItem as TotpAccount ?? _accounts.FirstOrDefault();
            if (selected == null)
            {
                LblInspectAccount.Text = "Konto: brak zapisanych kont";
                LblInspectUnix.Text = "—";
                LblInspectStep.Text = "—";
                LblInspectHmac.Text = "—";
                LblInspectOffset.Text = "—";
                LblInspectTrunc.Text = "—";
                LblInspectCode.Text = "—";
            }
            else
            {
                var trace = TotpEngine.ComputeTotpWithTrace(selected.SecretKey);
                LblInspectAccount.Text = $"Konto: {selected.DisplayName}";
                LblInspectUnix.Text = $"{trace.UnixSeconds} s";
                LblInspectStep.Text = trace.TimeStep.ToString();
                LblInspectHmac.Text = trace.HmacHex;
                LblInspectOffset.Text = $"0x{trace.Offset:X} ({trace.Offset})";
                LblInspectTrunc.Text = $"{trace.TruncatedHex} → {trace.BinaryCode}";
                LblInspectCode.Text = trace.Code.Length == 6 ? $"{trace.Code[..3]} {trace.Code[3..]}" : trace.Code;
            }

            var meta = VaultStorage.GetVaultMetadata();
            if (meta != null)
            {
                LblVaultFile.Text = $"{meta.FileName} ({meta.FileSizeBytes} B)";
                LblVaultLayout.Text = $"Salt {meta.SaltSize}B | Nonce {meta.NonceSize}B | Tag {meta.TagSize}B | Data {meta.CiphertextBytes}B";
            }
        }

        private void ShowToast(string message)
        {
            LblToast.Text = message;
            BorderToast.Visibility = Visibility.Visible;
            _toastTimer.Stop();
            _toastTimer.Start();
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
                    var loaded = VaultStorage.LoadVault(pass);
                    _accounts = new ObservableCollection<TotpAccount>(loaded);
                    ListAccounts.ItemsSource = _accounts;
                }
                else
                {
                    _accounts = new ObservableCollection<TotpAccount>
                    {
                        new TotpAccount { Issuer = "GitHub", AccountName = "developer@edu.pl", SecretKey = TotpEngine.GenerateSecret(20) },
                        new TotpAccount { Issuer = "Google", AccountName = "student@gmail.com", SecretKey = TotpEngine.GenerateSecret(20) },
                        new TotpAccount { Issuer = "AWS Console", AccountName = "admin@cloud.local", SecretKey = TotpEngine.GenerateSecret(20) }
                    };
                    ListAccounts.ItemsSource = _accounts;
                    VaultStorage.SaveVault(new List<TotpAccount>(_accounts), pass);
                }

                _masterPassword = pass;
                GridLockScreen.Visibility = Visibility.Collapsed;
                GridMainDashboard.Visibility = Visibility.Visible;
                LblLockError.Visibility = Visibility.Collapsed;

                if (_accounts.Count > 0)
                {
                    ListAccounts.SelectedIndex = 0;
                }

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
            BorderVerifyResult.Visibility = Visibility.Collapsed;
            TxtVerifyCode.Clear();
            GridQrModal.Visibility = Visibility.Collapsed;

            GridMainDashboard.Visibility = Visibility.Collapsed;
            GridLockScreen.Visibility = Visibility.Visible;
            LblLockError.Visibility = Visibility.Collapsed;
            UpdateLockScreenMode();
        }

        private void BtnGenerateSecret_Click(object sender, RoutedEventArgs e)
        {
            TxtNewSecret.Text = TotpEngine.GenerateSecret(20);
        }

        private void NewAccountField_TextChanged(object sender, TextChangedEventArgs e)
        {
            RefreshQrPreview();
        }

        private void RefreshQrPreview()
        {
            if (ImgAccountQr == null || TxtNewSecret == null || TxtNewIssuer == null || TxtNewAccount == null)
                return;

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

            if (Base32.ToBytes(secret).Length == 0)
            {
                MessageBox.Show("Klucz sekretny nie zawiera poprawnych znaków Base32 (A-Z, 2-7)!", "Błąd", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            var newAcc = new TotpAccount
            {
                Issuer = issuer,
                AccountName = account,
                SecretKey = secret.ToUpperInvariant().Replace(" ", "")
            };

            _accounts.Add(newAcc);
            ListAccounts.SelectedItem = newAcc;

            if (!string.IsNullOrEmpty(_masterPassword))
            {
                VaultStorage.SaveVault(new List<TotpAccount>(_accounts), _masterPassword);
            }

            UpdateAllTotpCodes();
            TxtNewSecret.Text = TotpEngine.GenerateSecret(20);
            ShowToast($"✓ Zapisano i zaszyfrowano konto: {issuer}");
        }

        private void BtnCopyCode_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is TotpAccount acc)
            {
                string raw = acc.CurrentCode.Replace(" ", "");
                if (raw.Length == 6)
                {
                    Clipboard.SetText(raw);
                    ShowToast($"✓ Skopiowano kod ({acc.Issuer}): {acc.CurrentCode}");
                }
            }
        }

        private void BtnShowQr_Click(object sender, RoutedEventArgs e)
        {
            if (sender is Button btn && btn.Tag is TotpAccount acc)
            {
                _qrModalAccount = acc;
                _isModalSecretVisible = false;
                LblQrModalTitle.Text = acc.Issuer;
                LblQrModalAccount.Text = acc.AccountName;
                ImgQrModal.Source = TotpEngine.GenerateQrCodeImage(acc.Issuer, acc.AccountName, acc.SecretKey);
                TxtQrModalSecret.Text = new string('•', Math.Max(16, acc.SecretKey.Length));
                BtnToggleModalSecret.Content = "Pokaż";
                GridQrModal.Visibility = Visibility.Visible;
            }
        }

        private void BtnToggleModalSecret_Click(object sender, RoutedEventArgs e)
        {
            if (_qrModalAccount == null) return;
            _isModalSecretVisible = !_isModalSecretVisible;
            TxtQrModalSecret.Text = _isModalSecretVisible
                ? _qrModalAccount.SecretKey
                : new string('•', Math.Max(16, _qrModalAccount.SecretKey.Length));
            BtnToggleModalSecret.Content = _isModalSecretVisible ? "Ukryj" : "Pokaż";
        }

        private void BtnCloseQrModal_Click(object sender, RoutedEventArgs e)
        {
            GridQrModal.Visibility = Visibility.Collapsed;
            _qrModalAccount = null;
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
                    UpdateAllTotpCodes();
                    ShowToast($"✓ Usunięto konto: {acc.Issuer}");
                }
            }
        }

        private void ListAccounts_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (ListAccounts.SelectedItem is TotpAccount selected)
            {
                LblVerifyAccount.Text = selected.DisplayName;
                BorderVerifyResult.Visibility = Visibility.Collapsed;
            }
            else
            {
                LblVerifyAccount.Text = "Wybierz konto z listy po lewej";
            }

            UpdateCryptoInspector();
        }

        private void TxtVerifyCode_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                BtnVerifyCode_Click(sender, e);
            }
        }

        private void BtnVerifyCode_Click(object sender, RoutedEventArgs e)
        {
            var selected = ListAccounts.SelectedItem as TotpAccount ?? _accounts.FirstOrDefault();
            if (selected == null)
            {
                MessageBox.Show("Najpierw wybierz konto z listy po lewej!", "Uwaga", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            string input = TxtVerifyCode.Text.Trim();
            var result = TotpEngine.ValidateCodeDetailed(selected.SecretKey, input, window: 1);

            BorderVerifyResult.Visibility = Visibility.Visible;
            if (result.IsValid)
            {
                string stepInfo = result.MatchedStepOffset switch
                {
                    0 => "Dopasowano bieżący krok czasowy T (idealna synchronizacja).",
                    -1 => "Dopasowano poprzedni krok T−1 (okno tolerancji −30 s).",
                    1 => "Dopasowano następny krok T+1 (okno tolerancji +30 s).",
                    _ => $"Dopasowano krok T{result.MatchedStepOffset:+#;-#}."
                };

                BorderVerifyResult.Background = new SolidColorBrush(Color.FromRgb(6, 78, 59));
                BorderVerifyResult.BorderBrush = new SolidColorBrush(Color.FromRgb(16, 185, 129));
                LblVerifyTitle.Foreground = new SolidColorBrush(Color.FromRgb(110, 231, 183));
                LblVerifyDetail.Foreground = new SolidColorBrush(Color.FromRgb(209, 250, 229));

                LblVerifyTitle.Text = "✓ Weryfikacja 2FA pomyślna!";
                LblVerifyDetail.Text = $"{stepInfo} Porównano stałoczasowo (FixedTimeEquals).";
            }
            else
            {
                BorderVerifyResult.Background = new SolidColorBrush(Color.FromRgb(127, 29, 29));
                BorderVerifyResult.BorderBrush = new SolidColorBrush(Color.FromRgb(239, 68, 68));
                LblVerifyTitle.Foreground = new SolidColorBrush(Color.FromRgb(252, 165, 165));
                LblVerifyDetail.Foreground = new SolidColorBrush(Color.FromRgb(254, 226, 226));

                LblVerifyTitle.Text = "✕ Kod niepoprawny lub wygasły";
                LblVerifyDetail.Text = "Wprowadzony kod nie pasuje do żadnego kroku w oknie tolerancji ±30 s (T−1, T, T+1).";
            }
        }
    }
}
