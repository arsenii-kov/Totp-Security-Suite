using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace TotpAuthenticatorApp
{
    public partial class MainWindow : Window
    {
        private readonly DispatcherTimer _timer;

        public MainWindow()
        {
            InitializeComponent();

            _timer = new DispatcherTimer
            {
                Interval = TimeSpan.FromSeconds(1)
            };
            _timer.Tick += Timer_Tick;
            _timer.Start();

            UpdateTotpDisplay();
            RefreshQrCode();
        }

        private void Timer_Tick(object? sender, EventArgs e)
        {
            UpdateTotpDisplay();
        }

        private void UpdateTotpDisplay()
        {
            string secret = TxtSecret.Text.Trim();
            if (string.IsNullOrEmpty(secret))
            {
                LblTotpCode.Text = "------";
                LblSecondsLeft.Text = "0s";
                PbTimeRemaining.Value = 0;
                return;
            }

            try
            {
                var (code, remaining) = TotpEngine.GetCurrentCode(secret);

                LblTotpCode.Text = code.Length == 6 ? $"{code[..3]} {code[3..]}" : code;
                LblSecondsLeft.Text = $"{remaining}s";
                PbTimeRemaining.Value = remaining;

                PbTimeRemaining.Foreground = remaining <= 5
                    ? new SolidColorBrush(Color.FromRgb(239, 68, 68))
                    : new SolidColorBrush(Color.FromRgb(245, 158, 11));
            }
            catch
            {
                LblTotpCode.Text = "ERR";
            }
        }

        private void RefreshQrCode()
        {
            try
            {
                string secret = TxtSecret.Text.Trim();
                string issuer = string.IsNullOrWhiteSpace(TxtIssuer.Text) ? "App" : TxtIssuer.Text.Trim();
                string account = string.IsNullOrWhiteSpace(TxtAccount.Text) ? "User" : TxtAccount.Text.Trim();

                if (!string.IsNullOrEmpty(secret))
                {
                    ImgQrCode.Source = TotpEngine.GenerateQrCodeImage(issuer, account, secret);
                }
            }
            catch
            {
                ImgQrCode.Source = null;
            }
        }

        private void OnConfigChanged(object sender, TextChangedEventArgs e)
        {
            if (!IsLoaded) return;
            UpdateTotpDisplay();
            RefreshQrCode();
        }

        private void BtnGenerateNewSecret_Click(object sender, RoutedEventArgs e)
        {
            TxtSecret.Text = TotpEngine.GenerateSecret(20);
            TxtInputCode.Clear();
            BorderResult.Visibility = Visibility.Collapsed;
        }

        private void BtnCopyCode_Click(object sender, RoutedEventArgs e)
        {
            string rawCode = LblTotpCode.Text.Replace(" ", "");
            if (rawCode.Length == 6)
            {
                Clipboard.SetText(rawCode);
                MessageBox.Show("Kod został skopiowany do schowka!", "Sukces", MessageBoxButton.OK, MessageBoxImage.Information);
            }
        }

        private void BtnVerify_Click(object sender, RoutedEventArgs e)
        {
            string secret = TxtSecret.Text.Trim();
            string input = TxtInputCode.Text.Trim();

            if (string.IsNullOrEmpty(input))
            {
                MessageBox.Show("Wprowadź kod!", "Uwaga", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            bool isValid = TotpEngine.ValidateCode(secret, input, window: 1);

            BorderResult.Visibility = Visibility.Visible;
            if (isValid)
            {
                BorderResult.Background = new SolidColorBrush(Color.FromArgb(50, 16, 185, 129));
                LblResult.Foreground = new SolidColorBrush(Color.FromRgb(52, 211, 153));
                LblResult.Text = "✓ AUTORYZACJA UDANA (KOD POPRAWNY)";
            }
            else
            {
                BorderResult.Background = new SolidColorBrush(Color.FromArgb(50, 239, 68, 68));
                LblResult.Foreground = new SolidColorBrush(Color.FromRgb(248, 113, 113));
                LblResult.Text = "✕ BŁĄD: KOD NIEPOPRAWNY LUB WYGASŁ";
            }
        }
    }
}