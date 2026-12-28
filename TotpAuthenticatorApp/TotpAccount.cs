using System;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Text.Json.Serialization;

namespace TotpAuthenticatorApp
{
    public class TotpAccount : INotifyPropertyChanged
    {
        public string Id { get; set; } = Guid.NewGuid().ToString();
        public string Issuer { get; set; } = string.Empty;
        public string AccountName { get; set; } = string.Empty;
        public string SecretKey { get; set; } = string.Empty;

        private string _currentCode = "------";
        [JsonIgnore]
        public string CurrentCode
        {
            get => _currentCode;
            set { _currentCode = value; OnPropertyChanged(); }
        }

        [JsonIgnore]
        public string DisplayName => string.IsNullOrWhiteSpace(AccountName)
            ? Issuer
            : $"{Issuer} ({AccountName})";

        public event PropertyChangedEventHandler? PropertyChanged;
        protected void OnPropertyChanged([CallerMemberName] string? propertyName = null)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }
    }
}
