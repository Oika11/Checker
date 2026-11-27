using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using CheatChecker.Core;

namespace CheatChecker.Windows;

/// <summary>
/// Embedded Authenticode verification through WinVerifyTrust (WINTRUST_ACTION_GENERIC_VERIFY_V2).
/// Revocation is checked from cache only (no network). Catalog-signed files are reported as
/// "Unsigned" (embedded signature absent) — see KNOWN_LIMITATIONS.md.
/// </summary>
public sealed class AuthenticodeVerifier : IAuthenticodeVerifier
{
    private static Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public AuthenticodeResult Verify(string path)
    {
        int hr;
        try { hr = Native.VerifyFile(path, GenericVerifyV2); }
        catch (Exception ex) { return new(AuthenticodeStatus.VerificationUnavailable, null, [], ex.Message); }

        var status = Map(hr);
        string? publisher = null; var chain = new List<string>();
        if (status != AuthenticodeStatus.Unsigned)
        {
            try
            {
                var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
                publisher = cert.GetNameInfo(X509NameType.SimpleName, false);
                using var ch = new X509Chain();
                ch.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                ch.Build(cert);
                foreach (var el in ch.ChainElements) chain.Add(el.Certificate.Subject);
            }
            catch { /* certificate not extractable; status from WinVerifyTrust stays authoritative */ }
        }
        return new(status, publisher, chain, $"WinVerifyTrust HRESULT 0x{hr:X8}");
    }

    public static AuthenticodeStatus Map(int hr) => unchecked((uint)hr) switch
    {
        0 => AuthenticodeStatus.Valid,
        0x800B0100 => AuthenticodeStatus.Unsigned,              // TRUST_E_NOSIGNATURE
        0x800B0003 => AuthenticodeStatus.VerificationUnavailable,// TRUST_E_SUBJECT_FORM_UNKNOWN
        0x800B0001 => AuthenticodeStatus.VerificationUnavailable,// TRUST_E_PROVIDER_UNKNOWN
        0x80096010 => AuthenticodeStatus.Invalid,               // TRUST_E_BAD_DIGEST
        0x800B010C => AuthenticodeStatus.Invalid,               // CERT_E_REVOKED
        0x80096019 => AuthenticodeStatus.Invalid,               // TRUST_E_BASIC_CONSTRAINTS
        0x800B0101 => AuthenticodeStatus.Invalid,               // CERT_E_EXPIRED
        0x800B0109 => AuthenticodeStatus.Untrusted,             // CERT_E_UNTRUSTEDROOT
        0x800B010A => AuthenticodeStatus.Untrusted,             // CERT_E_CHAINING
        0x800B0111 => AuthenticodeStatus.Untrusted,             // TRUST_E_EXPLICIT_DISTRUST
        0x800B0004 => AuthenticodeStatus.Untrusted,             // TRUST_E_SUBJECT_NOT_TRUSTED
        0x800B010E => AuthenticodeStatus.RevocationUnknown,     // CERT_E_REVOCATION_FAILURE
        0x80092013 => AuthenticodeStatus.RevocationUnknown,     // CRYPT_E_REVOCATION_OFFLINE
        0x80092012 => AuthenticodeStatus.RevocationUnknown,     // CRYPT_E_NO_REVOCATION_CHECK
        _ => AuthenticodeStatus.VerificationUnavailable,
    };

    private static class Native
    {
        private const uint WTD_UI_NONE = 2, WTD_REVOKE_WHOLECHAIN = 1, WTD_CHOICE_FILE = 1,
            WTD_STATEACTION_VERIFY = 1, WTD_STATEACTION_CLOSE = 2, WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = false)]
        private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);

        public static int VerifyFile(string path, Guid action)
        {
            var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = path };
            IntPtr pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
            try
            {
                Marshal.StructureToPtr(fileInfo, pFile, false);
                var data = new WINTRUST_DATA
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                    dwUIChoice = WTD_UI_NONE,
                    fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN,
                    dwUnionChoice = WTD_CHOICE_FILE,
                    pFile = pFile,
                    dwStateAction = WTD_STATEACTION_VERIFY,
                    dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL,
                };
                var noUi = new IntPtr(-1);
                int result = WinVerifyTrust(noUi, ref action, ref data);
                data.dwStateAction = WTD_STATEACTION_CLOSE;
                WinVerifyTrust(noUi, ref action, ref data);
                return result;
            }
            finally
            {
                Marshal.DestroyStructure<WINTRUST_FILE_INFO>(pFile);
                Marshal.FreeHGlobal(pFile);
            }
        }
    }
}
