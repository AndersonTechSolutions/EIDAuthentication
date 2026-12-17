#include <ntstatus.h>
#define WIN32_NO_STATUS
#include <windows.h>
#include <bcrypt.h>
#include <dsrole.h>
#include <lm.h>
#include <limits.h>
#include <sddl.h>
#include <tchar.h>
#include <wincrypt.h>

#include "EIDCardLibrary.h"
#include "AutoLogon.h"
#include "CertificateValidation.h"
#include "EnrollmentRecord.h"
#include "EnrollmentStorage.h"
#include "GPO.h"
#include "LsaSecretWrite.h"
#include "ProtectedEnrollment.h"
#include "SavedPinKey.h"
#include "StoredCredentialManagement.h"
#include "Tracing.h"

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Bcrypt.lib")
#pragma comment(lib, "Crypt32.lib")
#pragma comment(lib, "Netapi32.lib")

namespace
{
	const WCHAR EnrollmentSecret[] = L"L$_EID_EnrollmentV2_%08X";
	const PCWSTR EnrollmentPinSecrets[] = { L"L$_EID_EnrollmentPinA_%08X", L"L$_EID_EnrollmentPinB_%08X" };
	const WCHAR LegacyCredentialSecret[] = L"L$_EID__%08X";
	const WCHAR LegacyPinSecret[] = L"L$_EID_AutoLogonPin_%08X";
	const WCHAR LegacyStationPinSecret[] = L"L$_EID_AutoLogonPin";
	const WCHAR LegacyStaleKey[] = L"SOFTWARE\\EIDAuthentication\\StalePassword";
	const WCHAR SettingsKey[] = L"SOFTWARE\\EIDAuthentication";
	const WCHAR LsaOnlyWarnedValue[] = L"SavedPinLsaOnlyWarned";

	BOOL Finish(DWORD error)
	{
		SetLastError(error);
		return error == ERROR_SUCCESS;
	}

	DWORD LsaError(NTSTATUS status)
	{
		const DWORD error = LsaNtStatusToWinError(status);
		// Reserve FILE_NOT_FOUND for an actual absent secret, never a policy or RPC failure.
		return error == ERROR_FILE_NOT_FOUND ? ERROR_INVALID_DATA : error;
	}

	LSA_UNICODE_STRING SecretName(PWSTR name)
	{
		const USHORT length = static_cast<USHORT>(wcslen(name) * sizeof(WCHAR));
		return { length, length, name };
	}

	class LsaValue
	{
	public:
		LsaValue() : Data(NULL) {}
		~LsaValue()
		{
			if (Data)
			{
				const DWORD error = GetLastError();
				if (Data->Buffer)
					SecureZeroMemory(Data->Buffer, (Data->Length <= Data->MaximumLength ? Data->Length : Data->MaximumLength));
				LsaFreeMemory(Data);
				SetLastError(error);
			}
		}
		LsaValue(const LsaValue&) = delete;
		LsaValue& operator=(const LsaValue&) = delete;

		DWORD Read(PCWSTR format, DWORD rid)
		{
			WCHAR key[64];
			if (swprintf_s(key, ARRAYSIZE(key), format, rid) < 0)
				return ERROR_INVALID_NAME;
			LSA_UNICODE_STRING name = SecretName(key);
			LSA_OBJECT_ATTRIBUTES attributes = {};
			LSA_HANDLE policy = NULL;
			NTSTATUS status = LsaOpenPolicy(NULL, &attributes, POLICY_GET_PRIVATE_INFORMATION, &policy);
			if (status != STATUS_SUCCESS)
				return LsaError(status);
			status = LsaRetrievePrivateData(policy, &name, &Data);
			LsaClose(policy);
			if (status == STATUS_OBJECT_NAME_NOT_FOUND)
				return ERROR_FILE_NOT_FOUND;
			if (status != STATUS_SUCCESS)
				return LsaError(status);
			if (!Data || !Data->Length || Data->Length > Data->MaximumLength || !Data->Buffer)
				return ERROR_INVALID_DATA;
			return ERROR_SUCCESS;
		}

		const BYTE* Bytes() const { return reinterpret_cast<const BYTE*>(Data->Buffer); }
		DWORD Size() const { return Data->Length; }

	private:
		PLSA_UNICODE_STRING Data;
	};

	DWORD WriteSecret(PCWSTR format, DWORD rid, const BYTE* bytes, DWORD size, bool replaceHistory = false)
	{
		if (size > USHRT_MAX)
			return ERROR_INVALID_DATA;

		WCHAR key[64];
		if (swprintf_s(key, ARRAYSIZE(key), format, rid) < 0)
			return ERROR_INVALID_NAME;
		LSA_UNICODE_STRING name = SecretName(key);
		LSA_OBJECT_ATTRIBUTES attributes = {};
		LSA_HANDLE policy = NULL;
		NTSTATUS status = LsaOpenPolicy(NULL, &attributes, POLICY_CREATE_SECRET, &policy);
		if (status != STATUS_SUCCESS)
			return LsaError(status);
		const USHORT length = static_cast<USHORT>(size);
		LSA_UNICODE_STRING value = { length, length, reinterpret_cast<PWSTR>(const_cast<PBYTE>(bytes)) };
		status = replaceHistory ? ReplaceLsaSecretAndHistory(policy, &name, &value) :
			LsaStorePrivateData(policy, &name, bytes ? &value : NULL);
		LsaClose(policy);
		return status == STATUS_OBJECT_NAME_NOT_FOUND ? ERROR_FILE_NOT_FOUND : LsaError(status);
	}

	DWORD ParseCredential(const BYTE* bytes, size_t size, bool encryptedOnly,
		const BYTE** der, DWORD* derSize, EID_PRIVATE_DATA* header)
	{
		const size_t prefix = FIELD_OFFSET(EID_PRIVATE_DATA, Data);
		if (!bytes || size < prefix || size > USHRT_MAX)
			return ERROR_INVALID_DATA;
		DWORD type = 0;
		memcpy(&type, bytes, sizeof(type));
		const bool encrypted = type == eidpdtCrypted;
		if (!encrypted && (encryptedOnly || type != eidpdtClearText))
			return ERROR_INVALID_DATA;
		memcpy(header, bytes, prefix);
		const size_t keyStart = header->dwCertificatOffset + header->dwCertificatSize;
		const size_t passwordStart = keyStart + header->dwSymetricKeySize;
		const size_t end = prefix + passwordStart + header->dwPasswordSize;
		if (!header->dwCertificatSize || header->dwCertificatOffset != 0 ||
			header->dwSymetricKeyOffset != keyStart || header->dwPasswordOffset != passwordStart ||
			(end != size && end + sizeof(header->Data) != size) ||
			(encrypted && (!header->dwSymetricKeySize || !header->dwPasswordSize ||
				header->dwPasswordSize % 16 != 0)) ||
			(!encrypted && (header->dwSymetricKeySize || header->dwPasswordSize % sizeof(WCHAR) != 0)))
			return ERROR_INVALID_DATA;
		*der = bytes + prefix;
		*derSize = header->dwCertificatSize;
		return ERROR_SUCCESS;
	}

	DWORD CheckCredential(const BYTE* bytes, size_t size, bool cryptedOnly = false)
	{
		const BYTE* der = NULL;
		DWORD derSize = 0;
		EID_PRIVATE_DATA header = {};
		return ParseCredential(bytes, size, cryptedOnly, &der, &derSize, &header);
	}

	DWORD ReadRecord(DWORD rid, LsaValue* value, EnrollmentRecordView* record)
	{
		const DWORD error = value->Read(EnrollmentSecret, rid);
		if (error != ERROR_SUCCESS)
			return error;
		if (!ReadEnrollmentRecord(value->Bytes(), value->Size(), record))
			return ERROR_INVALID_DATA;
		return record->credentialSize ? CheckCredential(record->credential, record->credentialSize, record->transferId != nullptr) : ERROR_SUCCESS;
	}

	enum class TransferWrite { Preserve, Stage, Activate };

	// Call only while holding the enrollment mutex. The record write commits
	// the revision, transfer metadata, stale flag, credential, and saved PIN or its reference.
	DWORD WriteRecord(DWORD rid, EnrollmentRecordView record, BYTE* committedRevision = NULL,
		int replacedReference = -1, TransferWrite transfer = TransferWrite::Preserve)
	{
		const BYTE* overflow = NULL;
		uint8_t reference[EnrollmentPinReferenceSize];
		const bool transferred = record.transferId || transfer == TransferWrite::Stage;
		size_t size = EnrollmentRecordSize(record.credentialSize, record.pinSize, transferred, record.evidenceSize);
		const SavedPinForm form = ClassifySavedPin(record.pin, record.pinSize);
		if (!size && form == SavedPinForm::Sealed)
		{
			size = EnrollmentRecordSize(record.credentialSize, sizeof(reference), transferred, record.evidenceSize);
			overflow = record.pin;
			WriteEnrollmentPinReference(reference, replacedReference == 0 ? 1 : 0);
			record.pin = reference;
			record.pinSize = sizeof(reference);
		}
		const int storedReference = ReadEnrollmentPinReference(record.pin, record.pinSize);
		if (!size || (form == SavedPinForm::Invalid && record.pinSize != SealedPinSize &&
			!IsEnrollmentPinReference(record.pin, record.pinSize)) ||
			(record.evidenceSize && !IsEnrollmentRecoveryEvidence(record.evidence, record.evidenceSize)))
			return ERROR_INVALID_DATA;

		BYTE revision[EnrollmentRevisionSize];
		const NTSTATUS status = BCryptGenRandom(NULL, revision, sizeof(revision), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
		if (status != STATUS_SUCCESS)
			return LsaError(status);
		if (IsEmptyEnrollmentRevision(revision) ||
			(record.revision && memcmp(record.revision, revision, sizeof(revision)) == 0) ||
			(record.transferId && memcmp(record.transferId, revision, sizeof(revision)) == 0))
			return ERROR_RETRY;
		record.revision = revision;
		if (transfer == TransferWrite::Stage)
			record.transferId = revision;
		if (transfer == TransferWrite::Activate)
			record.activationRevision = revision;

		PBYTE bytes = static_cast<PBYTE>(HeapAlloc(GetProcessHeap(), 0, size));
		if (!bytes)
			return ERROR_OUTOFMEMORY;
		WriteEnrollmentRecord(bytes, record);
		// An oversized enrollment stages ciphertext in the inactive slot.
		// Only the record write publishes that slot and the new revision.
		DWORD error = overflow ?
			WriteSecret(EnrollmentPinSecrets[storedReference], rid, overflow, SealedPinSize) : ERROR_SUCCESS;
		if (error == ERROR_SUCCESS)
			error = WriteSecret(EnrollmentSecret, rid, bytes, static_cast<DWORD>(size),
				form != SavedPinForm::Legacy);
		SecureZeroMemory(bytes, size);
		HeapFree(GetProcessHeap(), 0, bytes);

		const int unused = error == ERROR_SUCCESS && storedReference != replacedReference ? replacedReference : -1;
		if (unused >= 0)
		{
			const DWORD cleanup = WriteSecret(EnrollmentPinSecrets[unused], rid, NULL, 0);
			if (cleanup != ERROR_SUCCESS && cleanup != ERROR_FILE_NOT_FOUND)
				EIDCardLibraryTrace(WINEVENT_LEVEL_WARNING, L"Unable to delete unused sealed PIN: 0x%08X", cleanup);
		}
		if (error == ERROR_SUCCESS && committedRevision)
			memcpy(committedRevision, revision, sizeof(revision));
		return error;
	}

	DWORD ReadCredential(DWORD rid, LsaValue* recordValue, LsaValue* legacyValue,
		const BYTE** credential, DWORD* credentialSize, EnrollmentRecordView* state = NULL)
	{
		EnrollmentRecordView record = {};
		const DWORD error = ReadRecord(rid, recordValue, &record);
		if (error == ERROR_SUCCESS)
		{
			if (!record.credentialSize)
				return ERROR_FILE_NOT_FOUND;
			*credential = record.credential;
			*credentialSize = static_cast<DWORD>(record.credentialSize);
			if (state)
				*state = record;
			return ERROR_SUCCESS;
		}
		if (error != ERROR_FILE_NOT_FOUND)
			return error;
		const DWORD legacyError = legacyValue->Read(LegacyCredentialSecret, rid);
		if (legacyError != ERROR_SUCCESS)
			return legacyError;
		*credential = legacyValue->Bytes();
		*credentialSize = legacyValue->Size();
		return CheckCredential(*credential, *credentialSize);
	}

	// Where a saved PIN lives: the versioned record, the legacy secret of the account, or
	// the station secret. The scope sealed with the PIN is the RID, 0 for the station.
	struct PinSlot
	{
		LsaValue recordValue, accountValue, stationValue, overflowValue;
		EnrollmentRecordView record = {};
		PCWSTR secret = NULL;
		DWORD scope = 0;
		const BYTE* pin = NULL;
		size_t pinSize = 0;
	};

	DWORD ReadPinSecret(PCWSTR secret, DWORD scope, LsaValue* value, PinSlot* slot)
	{
		slot->secret = secret;
		slot->scope = scope;
		const DWORD error = value->Read(secret, scope);
		if (error == ERROR_SUCCESS)
		{
			slot->pin = value->Bytes();
			slot->pinSize = value->Size();
		}
		return error;
	}

	void ReadRecordPin(DWORD rid, PinSlot* slot)
	{
		slot->scope = rid;
		slot->pin = slot->record.pin;
		slot->pinSize = slot->record.pinSize;
		const int reference = ReadEnrollmentPinReference(slot->pin, slot->pinSize);
		if (reference >= 0 && slot->overflowValue.Read(EnrollmentPinSecrets[reference], rid) == ERROR_SUCCESS &&
			ClassifySavedPin(slot->overflowValue.Bytes(), slot->overflowValue.Size()) == SavedPinForm::Sealed)
		{
			slot->pin = slot->overflowValue.Bytes();
			slot->pinSize = slot->overflowValue.Size();
		}
	}

	// The slot a saved PIN is read from. A versioned record or a present legacy secret
	// ends the search, so a PIN that can't be opened never falls back to another one.
	DWORD FindPinSlot(DWORD rid, BOOL allowStationPin, PinSlot* slot)
	{
		DWORD error;
		if (rid)
		{
			error = ReadRecord(rid, &slot->recordValue, &slot->record);
			if (error == ERROR_SUCCESS)
				ReadRecordPin(rid, slot);
			if (error != ERROR_FILE_NOT_FOUND)
				return error;
			error = ReadPinSecret(LegacyPinSecret, rid, &slot->accountValue, slot);
			if (error != ERROR_FILE_NOT_FOUND || !allowStationPin)
				return error == ERROR_FILE_NOT_FOUND ? ERROR_SUCCESS : error;
		}
		error = ReadPinSecret(LegacyStationPinSecret, 0, &slot->stationValue, slot);
		return error == ERROR_FILE_NOT_FOUND ? ERROR_SUCCESS : error;
	}

	// Call only while holding the enrollment mutex. A NULL pin clears the slot.
	DWORD WritePinSlot(DWORD rid, const PinSlot& slot, const BYTE* pin, size_t size)
	{
		if (!slot.secret)
		{
			EnrollmentRecordView record = slot.record;
			record.pin = pin;
			record.pinSize = size;
			const int oldReference = ReadEnrollmentPinReference(slot.record.pin, slot.record.pinSize);
			return WriteRecord(rid, record, NULL, oldReference);
		}
		const DWORD error = WriteSecret(slot.secret, slot.scope, pin, static_cast<DWORD>(size),
			ClassifySavedPin(pin, size) == SavedPinForm::Sealed);
		return !pin && error == ERROR_FILE_NOT_FOUND ? ERROR_SUCCESS : error;
	}

	void FormatPinOwner(DWORD scope, WCHAR (&owner)[32])
	{
		if (scope)
			swprintf_s(owner, ARRAYSIZE(owner), L"account RID 0x%X", scope);
		else
			wcscpy_s(owner, ARRAYSIZE(owner), L"the station");
	}

	DWORD RevealPin(const PinSlot& slot, PWSTR* pin)
	{
		BYTE text[EnrollmentPinTextMaxBytes];
		size_t size = 0;
		SavedPinKey key;
		DWORD error = RevealSavedPin(key, slot.scope, slot.pin, slot.pinSize, text, &size);
		if (error == ERROR_SUCCESS)
		{
			*pin = static_cast<PWSTR>(EIDAlloc(static_cast<DWORD>(size + sizeof(WCHAR))));
			if (*pin)
			{
				memcpy(*pin, text, size);
				(*pin)[size / sizeof(WCHAR)] = L'\0';
			}
			else
				error = ERROR_OUTOFMEMORY;
		}
		else if (ClassifySavedPin(slot.pin, slot.pinSize) == SavedPinForm::Sealed)
		{
			WCHAR owner[32];
			FormatPinOwner(slot.scope, owner);
			EIDAuditEvent(EVENTLOG_WARNING_TYPE, EID_EVENT_PIN_PROTECTION,
				L"The TPM did not open the saved tap sign-in PIN of %s (error 0x%08X). The PIN must be typed. The next sign-in with it saves it again.",
				owner, error);
		}
		SecureZeroMemory(text, sizeof(text));
		return error;
	}

	void ReportSealFailure(DWORD scope, DWORD error)
	{
		WCHAR owner[32];
		FormatPinOwner(scope, owner);
		if (error == SavedPinTpmMissing)
			EIDAuditEvent(EVENTLOG_WARNING_TYPE, EID_EVENT_PIN_PROTECTION,
				L"Did not save the tap sign-in PIN of %s: its saved PIN is sealed by a TPM this computer no longer reports. Clear the saved PIN to store one without the TPM.",
				owner);
		else
			EIDAuditEvent(EVENTLOG_WARNING_TYPE, EID_EVENT_PIN_PROTECTION,
				L"Did not seal the tap sign-in PIN of %s with the TPM (error 0x%08X).", owner, error);
	}

	DWORD SealPin(DWORD scope, const BYTE* pin, size_t size, SavedPinForm current, SavedPinField* field)
	{
		SavedPinKey key;
		const DWORD error = ProtectSavedPin(key, scope, pin, size, current, field);
		if (error != ERROR_SUCCESS)
			ReportSealFailure(scope, error);
		return error;
	}

	// Call while holding the enrollment mutex, after storing a PIN in legacy form.
	void WarnLsaOnlyOnce()
	{
		DWORD warned = 0, size = sizeof(warned);
		if (RegGetValueW(HKEY_LOCAL_MACHINE, SettingsKey, LsaOnlyWarnedValue, RRF_RT_REG_DWORD,
			NULL, &warned, &size) == ERROR_SUCCESS && warned)
			return;
		EIDAuditEvent(EVENTLOG_WARNING_TYPE, EID_EVENT_PIN_PROTECTION,
			L"This computer has no usable TPM 2.0, so saved tap sign-in PINs are protected by LSA secrets only. An offline copy of the disk exposes them unless the disk is encrypted. This warning is logged once.");
		warned = 1;
		RegSetKeyValueW(HKEY_LOCAL_MACHINE, SettingsKey, LsaOnlyWarnedValue, REG_DWORD, &warned, sizeof(warned));
	}

	DWORD MeasurePin(PCWSTR pin, DWORD* size)
	{
		*size = 0;
		if (!pin)
			return ERROR_SUCCESS;
		const size_t maximum = EnrollmentPinTextMaxBytes / sizeof(WCHAR);
		size_t length = 0;
		while (length <= maximum && pin[length])
			++length;
		if (!length || length > maximum)
			return ERROR_INVALID_PARAMETER;
		*size = static_cast<DWORD>(length * sizeof(WCHAR));
		return ERROR_SUCCESS;
	}

	DWORD ReadLegacyStale(DWORD rid, BOOL* stale)
	{
		WCHAR key[9];
		swprintf_s(key, ARRAYSIZE(key), L"%08X", rid);
		DWORD value = 0, size = sizeof(value);
		const LONG status = RegGetValueW(HKEY_LOCAL_MACHINE, LegacyStaleKey, key,
			RRF_RT_REG_DWORD, NULL, &value, &size);
		if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND && status != ERROR_PATH_NOT_FOUND)
			return status;
		*stale = value != 0;
		return ERROR_SUCCESS;
	}

	DWORD EnsureLegacyEmpty(DWORD rid)
	{
		LsaValue credential;
		DWORD error = credential.Read(LegacyCredentialSecret, rid);
		if (error != ERROR_FILE_NOT_FOUND)
			return error == ERROR_SUCCESS ? ERROR_NOT_SUPPORTED : error;
		LsaValue pin;
		error = pin.Read(LegacyPinSecret, rid);
		if (error != ERROR_FILE_NOT_FOUND)
			return error == ERROR_SUCCESS ? ERROR_NOT_SUPPORTED : error;
		BOOL stale = FALSE;
		error = ReadLegacyStale(rid, &stale);
		return error == ERROR_SUCCESS && stale ? ERROR_NOT_SUPPORTED : error;
	}

	DWORD ResolveLocalAccount(PCWSTR account, PCWSTR expectedSid, DWORD* rid)
	{
		if (!account || !*account || !expectedSid || !*expectedSid || wcspbrk(account, L"\\/"))
			return ERROR_INVALID_PARAMETER;

		PDSROLE_PRIMARY_DOMAIN_INFO_BASIC role = NULL;
		DWORD status = DsRoleGetPrimaryDomainInformation(NULL, DsRolePrimaryDomainInfoBasic,
			reinterpret_cast<PBYTE*>(&role));
		if (status != ERROR_SUCCESS)
			return status;
		if (!role)
			return ERROR_INVALID_DATA;
		const bool domainController = role->MachineRole == DsRole_RolePrimaryDomainController ||
			role->MachineRole == DsRole_RoleBackupDomainController;
		DsRoleFreeMemory(role);
		if (domainController)
			return ERROR_NOT_SUPPORTED;

		PSID sid = NULL;
		if (!ConvertStringSidToSidW(expectedSid, &sid))
			return GetLastError();
		PUSER_INFO_4 info = NULL;
		status = NetUserGetInfo(NULL, account, 4, reinterpret_cast<LPBYTE*>(&info));
		if (status == NERR_Success)
		{
			PSID actual = info ? info->usri4_user_sid : NULL;
			if (!actual || !IsValidSid(actual) || !EqualSid(actual, sid) ||
				!(*GetSidSubAuthorityCount(actual)))
				status = ERROR_NONE_MAPPED;
			else if ((info->usri4_flags & UF_ACCOUNTDISABLE) || !(info->usri4_flags & UF_NORMAL_ACCOUNT))
				status = ERROR_ACCOUNT_DISABLED;
			else
				*rid = *GetSidSubAuthority(actual, *GetSidSubAuthorityCount(actual) - 1);
			if (status == ERROR_SUCCESS && !*rid)
				status = ERROR_NONE_MAPPED;
		}
		if (info)
			NetApiBufferFree(info);
		LocalFree(sid);
		return status;
	}

	DWORD VerifyCertificateUnique(DWORD rid, const BYTE* der, DWORD derSize)
	{
		DWORD resume = 0;
		NET_API_STATUS status;
		do
		{
			PUSER_INFO_20 users = NULL;
			DWORD count = 0, total = 0;
			const DWORD previous = resume;
			status = NetUserEnum(NULL, 20, 0, reinterpret_cast<LPBYTE*>(&users),
				MAX_PREFERRED_LENGTH, &count, &total, &resume);
			DWORD error = ERROR_SUCCESS;
			if (status != NERR_Success && status != ERROR_MORE_DATA)
				error = status;
			else if (status == ERROR_MORE_DATA && (!count || resume == previous))
				error = ERROR_INVALID_DATA;

			for (DWORD i = 0; error == ERROR_SUCCESS && i < count; ++i)
			{
				const DWORD candidate = users[i].usri20_user_id;
				if (candidate == rid)
					continue;
				LsaValue recordValue, legacyValue;
				const BYTE* stored = NULL;
				DWORD size = 0;
				error = ReadCredential(candidate, &recordValue, &legacyValue, &stored, &size);
				if (error == ERROR_FILE_NOT_FOUND)
				{
					error = ERROR_SUCCESS;
					continue;
				}
				if (error != ERROR_SUCCESS)
					break;

				const BYTE* storedDer = NULL;
				DWORD storedDerSize = 0;
				EID_PRIVATE_DATA header = {};
				error = ParseCredential(stored, size, false, &storedDer, &storedDerSize, &header);
				if (error == ERROR_SUCCESS && storedDerSize == derSize && memcmp(storedDer, der, derSize) == 0)
					error = ERROR_ALREADY_ASSIGNED;
			}
			if (users)
				NetApiBufferFree(users);
			if (error != ERROR_SUCCESS)
				return error;
		} while (status == ERROR_MORE_DATA);
		return ERROR_SUCCESS;
	}

	DWORD MatchCertificateSha256(const BYTE* der, DWORD derSize, const BYTE expectedSha256[32])
	{
		BYTE sha256[32];
		DWORD size = sizeof(sha256);
		if (!CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, NULL, der, derSize, sha256, &size) ||
			size != sizeof(sha256))
			return ERROR_INVALID_DATA;
		return memcmp(sha256, expectedSha256, sizeof(sha256)) == 0 ? ERROR_SUCCESS : ERROR_NOT_FOUND;
	}

	DWORD VerifyCertificate(const BYTE* der, DWORD derSize, const EID_PRIVATE_DATA& header,
		const BYTE* expectedSha256)
	{
		BYTE sha1[CERT_HASH_LENGTH];
		DWORD sha1Size = sizeof(sha1);
		if (!IsSingleDerSequence(der, derSize) ||
			(expectedSha256 && MatchCertificateSha256(der, derSize, expectedSha256) != ERROR_SUCCESS) ||
			!CryptHashCertificate(0, CALG_SHA1, 0, der, derSize, sha1, &sha1Size) ||
			sha1Size != sizeof(sha1) || memcmp(sha1, header.Hash, sizeof(sha1)))
			return ERROR_INVALID_DATA;

		PCCERT_CONTEXT cert = CertCreateCertificateContext(X509_ASN_ENCODING, der, derSize);
		if (!cert)
			return GetLastError();

		DWORD error = ERROR_SUCCESS;
		const DWORD keyBits = CertGetPublicKeyLength(X509_ASN_ENCODING, &cert->pCertInfo->SubjectPublicKeyInfo);
		const char* keyOid = cert->pCertInfo->SubjectPublicKeyInfo.Algorithm.pszObjId;
		if (!keyBits || (keyBits + 7) / 8 != header.dwSymetricKeySize ||
			!keyOid || strcmp(keyOid, szOID_RSA_RSA) != 0)
			error = ERROR_INVALID_DATA;

		// Use the existing EKU/chain/TrustedPeople policy and require the local
		// Disallowed lookup itself to succeed. Its legacy helper tolerates IO errors.
		if (error == ERROR_SUCCESS)
		{
			HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
				CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"Disallowed");
			if (!store)
				error = GetLastError();
			else
			{
				PCCERT_CONTEXT blocked = CertFindCertificateInStore(store, X509_ASN_ENCODING,
					0, CERT_FIND_EXISTING, cert, NULL);
				if (blocked)
				{
					error = static_cast<DWORD>(CERT_E_REVOKED);
					CertFreeCertificateContext(blocked);
				}
				else if (GetLastError() != static_cast<DWORD>(CRYPT_E_NOT_FOUND))
					error = GetLastError();
				CertCloseStore(store, 0);
			}
			if (error == ERROR_SUCCESS && !IsTrustedCertificate(cert))
			{
				error = GetLastError();
				if (error == ERROR_SUCCESS)
					error = static_cast<DWORD>(CERT_E_UNTRUSTEDROOT);
			}
		}
		CertFreeCertificateContext(cert);
		return error;
	}
}

BOOL EIDReadEnrollmentMarker(DWORD rid, BYTE revision[16], BOOL* versioned, BOOL* needsActivation)
{
	if (!rid || !revision || !versioned)
		return Finish(ERROR_INVALID_PARAMETER);
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return Finish(lock.Status());
	LsaValue value;
	EnrollmentRecordView record = {};
	const DWORD error = ReadRecord(rid, &value, &record);
	if (needsActivation)
		*needsActivation = error == ERROR_SUCCESS && AwaitingEnrollmentActivation(record);
	if (error == ERROR_FILE_NOT_FOUND)
	{
		memset(revision, 0, EnrollmentRevisionSize);
		*versioned = FALSE;
		return Finish(ERROR_SUCCESS);
	}
	if (error == ERROR_SUCCESS)
	{
		memcpy(revision, record.revision, EnrollmentRevisionSize);
		*versioned = TRUE;
	}
	return Finish(error);
}

BOOL EIDEnrollmentCertificateMatches(DWORD rid, PCCERT_CONTEXT certificate)
{
	if (!rid || !certificate)
		return Finish(ERROR_INVALID_PARAMETER);
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return Finish(lock.Status());

	LsaValue record, legacy;
	const BYTE* credential = NULL;
	DWORD credentialSize = 0;
	DWORD error = ReadCredential(rid, &record, &legacy, &credential, &credentialSize);
	if (error != ERROR_SUCCESS)
		return Finish(error);
	const BYTE* der = NULL;
	DWORD derSize = 0;
	EID_PRIVATE_DATA header = {};
	error = ParseCredential(credential, credentialSize, false, &der, &derSize, &header);
	if (error == ERROR_SUCCESS &&
		(derSize != certificate->cbCertEncoded || memcmp(der, certificate->pbCertEncoded, derSize) != 0))
		error = ERROR_NOT_FOUND;
	return Finish(error);
}

DWORD EIDLoadEnrollmentCredential(DWORD rid, PBYTE* credential, DWORD* credentialSize)
{
	*credential = NULL;
	if (credentialSize)
		*credentialSize = 0;
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return lock.Status();
	LsaValue record, legacy;
	const BYTE* bytes = NULL;
	DWORD size = 0;
	const DWORD error = ReadCredential(rid, &record, &legacy, &bytes, &size);
	if (error != ERROR_SUCCESS)
		return error;
	*credential = static_cast<PBYTE>(EIDAlloc(size));
	if (!*credential)
		return ERROR_OUTOFMEMORY;
	memcpy(*credential, bytes, size);
	if (credentialSize)
		*credentialSize = size;
	return ERROR_SUCCESS;
}

DWORD EIDStoreEnrollmentCredential(DWORD rid, const BYTE* credential, DWORD credentialSize,
	BOOL manualImport, BOOL preserveTransfer)
{
	if (!rid || (!credential && (credentialSize || manualImport)))
		return ERROR_INVALID_PARAMETER;
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return lock.Status();
	LsaValue value;
	EnrollmentRecordView record = {};
	const DWORD recordError = ReadRecord(rid, &value, &record);
	if (recordError != ERROR_SUCCESS && recordError != ERROR_FILE_NOT_FOUND)
		return recordError;

	const int oldReference = ReadEnrollmentPinReference(record.pin, record.pinSize);
	if (!credential || manualImport || !preserveTransfer)
	{
		record.transferId = NULL;
		record.activationRevision = NULL;
		record.evidence = NULL;
		record.evidenceSize = 0;
	}

	if (credential)
	{
		const BYTE* der = NULL;
		DWORD derSize = 0;
		EID_PRIVATE_DATA header = {};
		DWORD error = ParseCredential(credential, credentialSize, manualImport != FALSE, &der, &derSize, &header);
		if (error != ERROR_SUCCESS)
			return error;
		if (manualImport)
		{
			error = VerifyCertificate(der, derSize, header, NULL);
			if (error != ERROR_SUCCESS)
				return error;
			record.pin = NULL;
			record.pinSize = 0;
			record.stale = false;
		}
		error = VerifyCertificateUnique(rid, der, derSize);
		if (error != ERROR_SUCCESS)
			return error;

		if (record.credential && !manualImport)
		{
			// A saved PIN belongs to the card that was enrolled when it was saved.
			const BYTE* oldDer = NULL;
			DWORD oldDerSize = 0;
			error = ParseCredential(record.credential, record.credentialSize, false, &oldDer, &oldDerSize, &header);
			if (error != ERROR_SUCCESS)
				return error;
			if (oldDerSize != derSize || memcmp(oldDer, der, derSize) != 0)
			{
				record.transferId = NULL;
				record.activationRevision = NULL;
				record.evidence = NULL;
				record.evidenceSize = 0;
				record.pin = NULL;
				record.pinSize = 0;
				record.stale = false;
			}
		}
	}
	else
	{
		record.pin = NULL;
		record.pinSize = 0;
		record.stale = false;
	}

	if (recordError == ERROR_FILE_NOT_FOUND)
		return WriteSecret(LegacyCredentialSecret, rid, credential, credentialSize);
	record.credential = credential;
	record.credentialSize = credentialSize;
	return WriteRecord(rid, record, NULL, oldReference);
}

DWORD EIDLoadEnrollmentPin(DWORD rid, BOOL allowStationPin, PWSTR* pin)
{
	*pin = NULL;
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return lock.Status();
	PinSlot slot;
	const DWORD error = FindPinSlot(rid, allowStationPin, &slot);
	return error == ERROR_SUCCESS ? RevealPin(slot, pin) : error;
}

DWORD EIDQueryEnrollmentPin(DWORD rid, BOOL allowStationPin, BOOL* sealed)
{
	*sealed = FALSE;
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return lock.Status();
	PinSlot slot;
	const DWORD error = FindPinSlot(rid, allowStationPin, &slot);
	if (error != ERROR_SUCCESS)
		return error;
	if (IsEnrollmentPinReference(slot.record.pin, slot.record.pinSize))
	{
		*sealed = TRUE;
		return ClassifySavedPin(slot.pin, slot.pinSize) == SavedPinForm::Sealed ?
			ERROR_SUCCESS : ERROR_DECRYPTION_FAILED;
	}
	switch (ClassifySavedPin(slot.pin, slot.pinSize))
	{
	case SavedPinForm::None:
		return ERROR_FILE_NOT_FOUND;
	case SavedPinForm::Invalid:
		return ERROR_INVALID_DATA;
	case SavedPinForm::Sealed:
		*sealed = TRUE;
		return ERROR_SUCCESS;
	case SavedPinForm::Legacy:
		break;
	}
	return ERROR_SUCCESS;
}

DWORD EIDStoreEnrollmentPin(DWORD rid, PCWSTR pin)
{
	DWORD size = 0;
	DWORD error = MeasurePin(pin, &size);
	if (error != ERROR_SUCCESS)
		return error;
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return lock.Status();
	PinSlot slot;
	error = FindPinSlot(rid, FALSE, &slot);
	if (!pin)
	{
		// A legacy secret is deleted even when it can't be read.
		if (slot.secret)
			return WritePinSlot(rid, slot, NULL, 0);
		return error != ERROR_SUCCESS || !slot.pinSize ? error : WritePinSlot(rid, slot, NULL, 0);
	}
	if (error != ERROR_SUCCESS)
		return error;

	if (!slot.secret && AwaitingEnrollmentActivation(slot.record))
		return ERROR_NOT_READY;

	SavedPinField field = {};
	error = SealPin(slot.scope, reinterpret_cast<const BYTE*>(pin), size,
		ClassifySavedPin(slot.pin, slot.pinSize), &field);
	if (error != ERROR_SUCCESS)
		return error;
	// Without a usable TPM an unchanged legacy PIN needs no write.
	if (!field.sealed && slot.pinSize == field.size && memcmp(slot.pin, field.bytes, field.size) == 0)
		return ERROR_SUCCESS;
	error = WritePinSlot(rid, slot, field.bytes, field.size);
	if (error == ERROR_SUCCESS && !field.sealed)
		WarnLsaOnlyOnce();
	return error;
}

DWORD EIDProtectEnrollmentPin(DWORD rid, BOOL allowStationPin)
{
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return lock.Status();
	PinSlot slot;
	DWORD error = FindPinSlot(rid, allowStationPin, &slot);
	if (error != ERROR_SUCCESS)
		return error;
	SavedPinField field = {};
	SavedPinKey key;
	error = SealLegacyPin(key, slot.scope, slot.pin, slot.pinSize, &field);
	if (error != ERROR_SUCCESS)
	{
		ReportSealFailure(slot.scope, error);
		return error;
	}
	if (!field.sealed)
	{
		if (ClassifySavedPin(slot.pin, slot.pinSize) == SavedPinForm::Legacy)
			WarnLsaOnlyOnce();
		return ERROR_SUCCESS;
	}
	error = WritePinSlot(rid, slot, field.bytes, field.size);
	if (error == ERROR_SUCCESS)
	{
		WCHAR owner[32];
		FormatPinOwner(slot.scope, owner);
		EIDAuditEvent(EVENTLOG_INFORMATION_TYPE, EID_EVENT_PIN_PROTECTION,
			L"Sealed the saved tap sign-in PIN of %s with the TPM.", owner);
	}
	return error;
}

DWORD EIDLoadEnrollmentStale(DWORD rid, BOOL* stale)
{
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return lock.Status();
	LsaValue value;
	EnrollmentRecordView record = {};
	const DWORD error = ReadRecord(rid, &value, &record);
	if (error == ERROR_FILE_NOT_FOUND)
		return ReadLegacyStale(rid, stale);
	if (error == ERROR_SUCCESS)
		*stale = record.stale;
	return error;
}

DWORD EIDStoreEnrollmentStale(DWORD rid, BOOL stale)
{
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return lock.Status();
	LsaValue value;
	EnrollmentRecordView record = {};
	const DWORD error = ReadRecord(rid, &value, &record);
	if (error == ERROR_SUCCESS)
	{
		if (record.stale == (stale != FALSE))
			return ERROR_SUCCESS;
		record.stale = stale != FALSE;
		return WriteRecord(rid, record);
	}
	if (error != ERROR_FILE_NOT_FOUND)
		return error;

	WCHAR key[9];
	swprintf_s(key, ARRAYSIZE(key), L"%08X", rid);
	if (stale)
	{
		const DWORD enabled = 1;
		return RegSetKeyValueW(HKEY_LOCAL_MACHINE, LegacyStaleKey, key, REG_DWORD, &enabled, sizeof(enabled));
	}
	const LONG status = RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, LegacyStaleKey, key);
	return status == ERROR_FILE_NOT_FOUND ? ERROR_SUCCESS : status;
}

BOOL EIDReadEnrollmentRevision(PCWSTR account, PCWSTR expectedSid, BYTE revision[16])
{
	if (!revision)
		return Finish(ERROR_INVALID_PARAMETER);
	DWORD error = EIDCheckLocalSystem();
	if (error != ERROR_SUCCESS)
		return Finish(error);
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return Finish(lock.Status());

	DWORD rid = 0;
	error = ResolveLocalAccount(account, expectedSid, &rid);
	if (error != ERROR_SUCCESS)
		return Finish(error);
	LsaValue value;
	EnrollmentRecordView record = {};
	error = ReadRecord(rid, &value, &record);
	if (error == ERROR_FILE_NOT_FOUND)
	{
		error = EnsureLegacyEmpty(rid);
		if (error == ERROR_SUCCESS)
			memset(revision, 0, EnrollmentRevisionSize);
	}
	else if (error == ERROR_SUCCESS)
		memcpy(revision, record.revision, EnrollmentRevisionSize);
	return Finish(error);
}

static bool ProtectedCopyDeadlineIsLive(ULONGLONG expiresAt)
{
	FILETIME systemTime = {};
	GetSystemTimeAsFileTime(&systemTime);
	ULARGE_INTEGER ticks = {};
	ticks.LowPart = systemTime.dwLowDateTime;
	ticks.HighPart = systemTime.dwHighDateTime;
	constexpr ULONGLONG epoch = 11644473600ULL;
	const ULONGLONG seconds = ticks.QuadPart / 10000000ULL;
	if (seconds < epoch)
		return false;
	const ULONGLONG now = seconds - epoch;
	return expiresAt > now && expiresAt - now <= 90;
}

static BOOL WriteProtectedEnrollment(PCWSTR account, PCWSTR expectedSid,
	const BYTE expectedRevision[16], const BYTE expectedCertSha256[32],
	const BYTE* credential, DWORD credentialSize, PCWSTR pin, ULONGLONG expiresAt,
	const BYTE* evidence, DWORD evidenceSize, BYTE committedRevision[16])
{
	if (!expectedRevision || !expectedCertSha256 || !committedRevision)
		return Finish(ERROR_INVALID_PARAMETER);
	DWORD error = EIDCheckLocalSystem();
	if (error != ERROR_SUCCESS)
		return Finish(error);
	DWORD pinSize = 0;
	error = MeasurePin(pin, &pinSize);
	if (error != ERROR_SUCCESS)
		return Finish(error);
	// The size limit does not depend on whether this computer can seal the PIN.
	if (pin ? !EnrollmentRecordSize(credentialSize, EnrollmentPinTextMaxBytes) :
		(!CanStageEnrollmentCredential(credentialSize) || !IsEnrollmentRecoveryEvidence(evidence, evidenceSize)))
		return Finish(ERROR_INVALID_DATA);

	const BYTE* der = NULL;
	DWORD derSize = 0;
	EID_PRIVATE_DATA header = {};
	error = ParseCredential(credential, credentialSize, true, &der, &derSize, &header);
	if (error != ERROR_SUCCESS)
		return Finish(error);

	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return Finish(lock.Status());
	DWORD rid = 0;
	error = ResolveLocalAccount(account, expectedSid, &rid);
	if (error != ERROR_SUCCESS)
		return Finish(error);

	LsaValue value;
	EnrollmentRecordView record = {};
	const DWORD currentStatus = ReadRecord(rid, &value, &record);
	if (currentStatus != ERROR_SUCCESS && currentStatus != ERROR_FILE_NOT_FOUND)
		return Finish(currentStatus);

	const EnrollmentRecordView candidate = { NULL, credential, credentialSize,
		reinterpret_cast<const BYTE*>(pin), pinSize, false, NULL, NULL, evidence, evidenceSize };
	bool sealed = false;
	const auto store = [&](const EnrollmentRecordView& replacement) -> DWORD
	{
		if (currentStatus == ERROR_FILE_NOT_FOUND)
		{
			const DWORD status = EnsureLegacyEmpty(rid);
			if (status != ERROR_SUCCESS)
				return status;
		}
		DWORD status = VerifyCertificate(der, derSize, header, expectedCertSha256);
		if (status != ERROR_SUCCESS)
			return status;
		status = VerifyCertificateUnique(rid, der, derSize);
		if (status != ERROR_SUCCESS)
			return status;
		DWORD verifiedRid = 0;
		status = ResolveLocalAccount(account, expectedSid, &verifiedRid);
		if (status != ERROR_SUCCESS || verifiedRid != rid)
			return status == ERROR_SUCCESS ? ERROR_NONE_MAPPED : status;
		if (!pin && !ProtectedCopyDeadlineIsLive(expiresAt))
			return ERROR_TIMEOUT;
		const int oldReference = ReadEnrollmentPinReference(record.pin, record.pinSize);
		if (!pin)
			return WriteRecord(rid, replacement, committedRevision, oldReference, TransferWrite::Stage);
		SavedPinField field = {};
		status = SealPin(rid, replacement.pin, replacement.pinSize,
			ClassifySavedPin(record.pin, record.pinSize), &field);
		if (status != ERROR_SUCCESS)
			return status;
		EnrollmentRecordView stored = replacement;
		stored.pin = field.bytes;
		stored.pinSize = field.size;
		sealed = field.sealed;
		return WriteRecord(rid, stored, committedRevision, oldReference);
	};
	bool replayed = false;
	const auto replay = [&](const BYTE* transferId) -> DWORD
	{
		if (!ProtectedCopyDeadlineIsLive(expiresAt))
			return ERROR_TIMEOUT;
		const DWORD status = VerifyCertificate(der, derSize, header, expectedCertSha256);
		if (status == ERROR_SUCCESS)
		{
			memcpy(committedRevision, transferId, EnrollmentRevisionSize);
			replayed = true;
		}
		return status;
	};
	const DWORD conflict = ERROR_REVISION_MISMATCH;
	error = pin ? CompareAndCommitEnrollment(record, expectedRevision, candidate, conflict, store) :
		CompareAndStageEnrollment(record, expectedRevision, candidate, conflict,
			static_cast<DWORD>(ERROR_ALREADY_EXISTS), store, replay);
	if (error == ERROR_SUCCESS && !replayed)
	{
		if (pin)
		{
			if (!sealed)
				WarnLsaOnlyOnce();
			EIDAuditEvent(EVENTLOG_INFORMATION_TYPE, EID_EVENT_CARD_ENROLLED,
				L"Imported protected card enrollment and saved PIN for local account %s (RID 0x%X, PIN %s).",
				account, rid, sealed ? L"sealed by the TPM" : L"in LSA only");
		}
		else
			EIDAuditEvent(EVENTLOG_INFORMATION_TYPE, EID_EVENT_CARD_ENROLLED,
				L"Staged protected card enrollment for local account %s (RID 0x%X).", account, rid);
	}
	return Finish(error);
}

BOOL EIDCommitProtectedEnrollment(PCWSTR account, PCWSTR expectedSid,
	const BYTE expectedRevision[16], const BYTE expectedCertSha256[32],
	const BYTE* credential, DWORD credentialSize, PCWSTR pin, BYTE committedRevision[16])
{
	if (!pin)
		return Finish(ERROR_INVALID_PARAMETER);
	return WriteProtectedEnrollment(account, expectedSid, expectedRevision, expectedCertSha256,
		credential, credentialSize, pin, 0, NULL, 0, committedRevision);
}

BOOL EIDStageProtectedEnrollment(PCWSTR account, PCWSTR expectedSid,
	const BYTE expectedRevision[16], const BYTE expectedCertSha256[32],
	const BYTE* credential, DWORD credentialSize, ULONGLONG expiresAt, const BYTE* evidence,
	DWORD evidenceSize, BYTE transferId[16])
{
	return WriteProtectedEnrollment(account, expectedSid, expectedRevision, expectedCertSha256,
		credential, credentialSize, NULL, expiresAt, evidence, evidenceSize, transferId);
}

BOOL EIDReadEnrollmentRecovery(PCWSTR account, PCWSTR expectedSid, BYTE transferId[16],
	PBYTE* evidence, DWORD* evidenceSize)
{
	if (!transferId || !evidence || !evidenceSize)
		return Finish(ERROR_INVALID_PARAMETER);
	*evidence = NULL;
	*evidenceSize = 0;
	// The caller can treat NOT_FOUND as absence only when the record itself has no evidence.
	const auto failed = [](DWORD error) -> BOOL
	{
		return Finish(error == ERROR_NOT_FOUND ? ERROR_GEN_FAILURE : error);
	};

	DWORD error = EIDCheckLocalSystem();
	if (error != ERROR_SUCCESS)
		return failed(error);
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return failed(lock.Status());
	DWORD rid = 0;
	error = ResolveLocalAccount(account, expectedSid, &rid);
	if (error != ERROR_SUCCESS)
		return failed(error);

	LsaValue value;
	EnrollmentRecordView record = {};
	error = ReadRecord(rid, &value, &record);
	if (error == ERROR_FILE_NOT_FOUND || (error == ERROR_SUCCESS && !record.evidenceSize))
		return Finish(ERROR_NOT_FOUND);
	if (error != ERROR_SUCCESS)
		return failed(error);

	const BYTE* der = NULL;
	DWORD derSize = 0;
	EID_PRIVATE_DATA header = {};
	error = ParseCredential(record.credential, record.credentialSize, true, &der, &derSize, &header);
	if (error == ERROR_SUCCESS)
		error = VerifyCertificate(der, derSize, header, NULL);
	if (error != ERROR_SUCCESS)
		return failed(error);

	PBYTE copy = static_cast<PBYTE>(HeapAlloc(GetProcessHeap(), 0, record.evidenceSize));
	if (!copy)
		return Finish(ERROR_OUTOFMEMORY);
	memcpy(copy, record.evidence, record.evidenceSize);
	memcpy(transferId, record.transferId, EnrollmentRevisionSize);
	*evidence = copy;
	*evidenceSize = static_cast<DWORD>(record.evidenceSize);
	return Finish(ERROR_SUCCESS);
}

BOOL EIDExportCryptedEnrollment(PCWSTR account, PCWSTR expectedSid, const BYTE expectedCertSha256[32],
	ULONGLONG expiresAt, DWORD maxCredentialSize, PBYTE* credential, DWORD* credentialSize)
{
	*credential = NULL;
	*credentialSize = 0;
	if (!expectedCertSha256)
		return Finish(ERROR_INVALID_PARAMETER);
	DWORD error = EIDCheckLocalSystem();
	if (error != ERROR_SUCCESS)
		return Finish(error);

	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return Finish(lock.Status());
	DWORD rid = 0;
	error = ResolveLocalAccount(account, expectedSid, &rid);
	if (error != ERROR_SUCCESS)
		return Finish(error);

	LsaValue value, legacy;
	const BYTE* bytes = NULL;
	DWORD size = 0;
	EnrollmentRecordView state = {};
	error = ReadCredential(rid, &value, &legacy, &bytes, &size, &state);
	if (error != ERROR_SUCCESS)
		return Finish(error);
	if (AwaitingEnrollmentActivation(state))
		return Finish(ERROR_NOT_READY);
	BOOL stale = state.stale;
	if (!state.revision)
	{
		error = ReadLegacyStale(rid, &stale);
		if (error != ERROR_SUCCESS)
			return Finish(error);
	}
	if (stale)
		return Finish(ERROR_PASSWORD_EXPIRED);
	const BYTE* der = NULL;
	DWORD derSize = 0;
	EID_PRIVATE_DATA header = {};
	error = ParseCredential(bytes, size, true, &der, &derSize, &header);
	if (error == ERROR_SUCCESS)
		error = VerifyCertificate(der, derSize, header, expectedCertSha256);
	if (error != ERROR_SUCCESS)
		return Finish(error);

	// Some legacy records reserve an unused trailing DWORD. Copy only the
	// validated record fields, without trailing space or any enrollment metadata.
	const DWORD fieldSize = FIELD_OFFSET(EID_PRIVATE_DATA, Data) + header.dwPasswordOffset + header.dwPasswordSize;
	if (fieldSize > maxCredentialSize || !CanStageEnrollmentCredential(fieldSize))
		return Finish(ERROR_INVALID_DATA);
	DWORD verifiedRid = 0;
	error = ResolveLocalAccount(account, expectedSid, &verifiedRid);
	if (error != ERROR_SUCCESS || verifiedRid != rid)
		return Finish(error == ERROR_SUCCESS ? ERROR_NONE_MAPPED : error);

	if (!ProtectedCopyDeadlineIsLive(expiresAt))
		return Finish(ERROR_TIMEOUT);
	PBYTE copy = static_cast<PBYTE>(HeapAlloc(GetProcessHeap(), 0, fieldSize));
	if (!copy)
		return Finish(ERROR_OUTOFMEMORY);
	memcpy(copy, bytes, fieldSize);
	*credential = copy;
	*credentialSize = fieldSize;
	return Finish(ERROR_SUCCESS);
}

BOOL EIDReadEnrollmentActivation(PCWSTR account, PCWSTR expectedSid, const BYTE transferId[16],
	const BYTE expectedCertSha256[32], BYTE activationRevision[16])
{
	// 1168 is reserved for a conclusive mismatch, not a lower-level API failure.
	const auto failed = [](DWORD error) -> BOOL
	{
		return Finish(error == ERROR_NOT_FOUND ? ERROR_GEN_FAILURE : error);
	};

	if (!transferId || !expectedCertSha256 || !activationRevision)
		return Finish(ERROR_INVALID_PARAMETER);
	DWORD error = EIDCheckLocalSystem();
	if (error != ERROR_SUCCESS)
		return failed(error);
	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return failed(lock.Status());
	DWORD rid = 0;
	error = ResolveLocalAccount(account, expectedSid, &rid);
	if (error != ERROR_SUCCESS)
		return failed(error);

	PinSlot slot;
	error = ReadRecord(rid, &slot.recordValue, &slot.record);
	if (error == ERROR_FILE_NOT_FOUND)
		return Finish(ERROR_NOT_FOUND);
	if (error != ERROR_SUCCESS)
		return failed(error);
	const EnrollmentRecordView& record = slot.record;
	const TransferStatus status = EnrollmentTransferStatus(record, transferId,
		GetPolicyValue(AutoLogonOnCardInsert) != 0);
	if (status == TransferStatus::Missing)
		return Finish(ERROR_NOT_FOUND);

	const BYTE* der = NULL;
	DWORD derSize = 0;
	EID_PRIVATE_DATA header = {};
	error = ParseCredential(record.credential, record.credentialSize, true, &der, &derSize, &header);
	if (error == ERROR_SUCCESS)
		error = VerifyCertificate(der, derSize, header, NULL);
	if (error != ERROR_SUCCESS)
		return failed(error);
	error = MatchCertificateSha256(der, derSize, expectedCertSha256);
	if (error != ERROR_SUCCESS)
		return Finish(error);
	if (status == TransferStatus::PolicyDisabled)
		return Finish(ERROR_ACCESS_DISABLED_BY_POLICY);
	if (status != TransferStatus::Active)
		return Finish(ERROR_NOT_READY);
	ReadRecordPin(rid, &slot);
	BYTE pin[EnrollmentPinTextMaxBytes];
	size_t pinSize = 0;
	SavedPinKey key;
	error = RevealSavedPin(key, rid, slot.pin, slot.pinSize, pin, &pinSize);
	SecureZeroMemory(pin, sizeof(pin));
	if (error != ERROR_SUCCESS)
		return failed(error);
	memcpy(activationRevision, record.activationRevision, EnrollmentRevisionSize);
	return Finish(ERROR_SUCCESS);
}

BOOL EIDActivateEnrollment(DWORD rid, const BYTE expectedRevision[16], PCWSTR typedPin)
{
	if (!rid || !expectedRevision || !typedPin)
		return Finish(ERROR_INVALID_PARAMETER);
	DWORD error = EIDCheckLocalSystem();
	if (error != ERROR_SUCCESS)
		return Finish(error);
	DWORD pinSize = 0;
	error = MeasurePin(typedPin, &pinSize);
	if (error != ERROR_SUCCESS)
		return Finish(error);

	EnrollmentLock lock;
	if (lock.Status() != ERROR_SUCCESS)
		return Finish(lock.Status());
	LsaValue value;
	EnrollmentRecordView record = {};
	error = ReadRecord(rid, &value, &record);
	if (error != ERROR_SUCCESS)
		return Finish(error);
	if (!AwaitingEnrollmentActivation(record) || memcmp(record.revision, expectedRevision, EnrollmentRevisionSize) != 0)
		return Finish(ERROR_REVISION_MISMATCH);

	SavedPinField field = {};
	error = SealPin(rid, reinterpret_cast<const BYTE*>(typedPin), pinSize, SavedPinForm::None, &field);
	if (error != ERROR_SUCCESS)
		return Finish(error);
	record.pin = field.bytes;
	record.pinSize = field.size;
	record.stale = false;
	error = WriteRecord(rid, record, NULL, -1, TransferWrite::Activate);
	if (error == ERROR_SUCCESS && !field.sealed)
		WarnLsaOnlyOnce();
	return Finish(error);
}
