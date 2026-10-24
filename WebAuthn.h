#pragma once

#include <string>
#include <array>
#include <cstring>
#include <ctime>
#include <iostream>
#include <span>

//Mostly built based on 
//https://github.com/duo-labs/py_webauthn/

// tests: https://github.com/duo-labs/py_webauthn/tree/master/tests

// RapidJSON
#include "Json.h"
using json = Json;

//https://github.com/aklomp/base64
#include "base64/include/libbase64.h"

//https://github.com/PJK/libcbor
#include "libcbor/src/cbor.h"

//https://github.com/jimmy-park/openssl-cmake
//https://github.com/openssl/openssl
#include <openssl/rsa.h>
#include <openssl/bn.h>
#include <openssl/sha.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/err.h>

#include "libwebutil/WebUtil.h"

namespace libwebauthn
{

static bool debugPrint = false;

/**
    Attributes:
    `credential_id`: The generated credential's ID
    `credential_public_key`: The generated credential's public key
    `sign_count`: How many times the authenticator says the credential was used
    `aaguid`: A 128-bit identifier indicating the type and vendor of the authenticator
    `fmt`: The attestation format
    `credential_type`: The literal string "public-key"
    `user_verified`: Whether the user was verified by the authenticator
    `attestation_object`: The raw attestation object for later scrutiny
/**/
struct VerifiedRegistration
{
    std::vector<uint8_t> credentialId;
    std::vector<uint8_t> credentialPublicKey;
    uint32_t signCount = 0;
    std::string aaguid;
    std::string fmt;
    std::string credType;
    bool userVerified;
    std::string attestationObjectBase64Str;
    bool isMultiDevice;
    bool isBackedUp;

    json toJSON()
    {
        json j;
        
        j["credentialId"] = credentialId;
        j["credentialPublicKey"] = credentialPublicKey;

        j["signCount"] = signCount;
        j["aaguid"] = aaguid;
        j["fmt"] = fmt;
        j["credType"] = credType;
        j["userVerified"] = userVerified;
        j["attestationObjectBase64Str"] = attestationObjectBase64Str;
        j["isMultiDevice"] = isMultiDevice;
        j["isBackedUp"] = isBackedUp;

        return j;
    }

    static VerifiedRegistration fromJSON(const json& j)
    {
        VerifiedRegistration vr;
        vr.credentialId = j["credentialId"].get<std::vector<uint8_t>>();
        vr.credentialPublicKey = j["credentialPublicKey"].get<std::vector<uint8_t>>();
        vr.signCount = j["signCount"];
        vr.aaguid = j["aaguid"];
        vr.fmt = j["fmt"];
        vr.credType = j["credType"];
        vr.userVerified = j["userVerified"];
        vr.attestationObjectBase64Str = j["attestationObjectBase64Str"];
        vr.isMultiDevice = j["isMultiDevice"];
        vr.isBackedUp = j["isBackedUp"];

        return vr;
    }
};

struct VerifiedAuthentication
{
    std::vector<uint8_t> credentialId;
    uint32_t newSignCount;
    bool isMultiDevice;
    bool isBackedUp;
    bool userVerified;
};

/**
    Attributes:
    `type`: The literal string `"public-key"`
    `id`: The sequence of bytes representing the credential's ID
    (optional) `transports`: The types of connections to the client/browser the authenticator supports
/**/
struct PublicKeyCredentialDescriptor
{
    std::vector<uint8_t> id;
    std::string type = "public-key";
    std::vector<std::string> transports;
};

struct AuthenticatorSelectionCriteria
{
    std::string attachment; //platform, cross-platform
    std::string residentKey; //discouraged, preferred, required
    bool requireResidentKey = false;
    std::string userVerification = "preferred"; //discouraged, preferred, required
};

// COSE algorithm identifiers from the IANA COSE Algorithms registry (RFC 9053).
// The numeric values are the on-wire `alg` numbers.
enum class PubKeyAlg : int32_t
{
    ECDSA_SHA_256 = -7,              // ES256
    EDDSA = -8,                      // EdDSA
    ECDSA_SHA_384 = -35,             // ES384
    ECDSA_SHA_512 = -36,             // ES512
    RSASSA_PSS_SHA_256 = -37,        // PS256
    RSASSA_PSS_SHA_384 = -38,        // PS384
    RSASSA_PSS_SHA_512 = -39,        // PS512
    RSASSA_PKCS1_v1_5_SHA_256 = -257, // RS256
    RSASSA_PKCS1_v1_5_SHA_384 = -258, // RS384
    RSASSA_PKCS1_v1_5_SHA_512 = -259, // RS512
    // RS1. Not advertised. TPM attestation fixtures still sign certInfo with it.
    RSASSA_PKCS1_v1_5_SHA_1 = -65535
};

// ES256, EdDSA, and RS256 are the algorithms the vendored py_webauthn fixtures
// actually present. Further COSE ids are verified when a credential uses them,
// but they are not advertised until a fixture covers them.
// RSASSA-PKCS1-v1_5-SHA-1 is intentionally absent.
const std::vector<PubKeyAlg> defaultSupportedPubKeyAlgos = {
    PubKeyAlg::ECDSA_SHA_256,
    PubKeyAlg::EDDSA,
    PubKeyAlg::RSASSA_PKCS1_v1_5_SHA_256
};

// PEM trust anchors keyed by attestation fmt. An empty list skips chain
// checks for packed/fido-u2f/tpm (signature is still checked) and fails closed
// for apple, android-key, and android-safetynet, which require a known root.
struct AttestationRoots
{
    std::vector<std::string> packed;
    std::vector<std::string> fidoU2f;
    std::vector<std::string> apple;
    std::vector<std::string> tpm;
    std::vector<std::string> androidKey;
    std::vector<std::string> androidSafetynet;
};

namespace internal
{

enum class COSEKey : int32_t
{
    KTY = 1,
    ALG = 3,
    // EC2, OKP
    CRV = -1,
    X = -2,
    // EC2
    Y = -3,
    // RSA
    N = -1,
    E = -2
};

enum class PubKeyType : int32_t
{
    OKP = 1,
    EC2 = 2,
    RSA = 3
};

enum class PubKeyCrv : int32_t
{
    P256 = 1,       //EC2, NIST P-256 also known as secp256r1
    P384 = 2,       //EC2, NIST P-384 also known as secp384r1
    P521 = 3,       //EC2, NIST P-521 also known as secp521r1
    ED25519 = 6     //OKP, Ed25519 for use w/ EdDSA only
};

struct DecodedPublicKey
{
    PubKeyType kty;
    PubKeyAlg alg; 
};

int PublicKeyCrvToOpenSSLNid(PubKeyCrv crv)
{
    switch(crv)
    {
        case PubKeyCrv::P256: return NID_X9_62_prime256v1;
        case PubKeyCrv::P384: return NID_secp384r1;
        case PubKeyCrv::P521: return NID_secp521r1;
        //case ED25519: return 0; //this EDDSA, not ECDSA so this is different
        // The curve comes from the credential's COSE key, which the client sends. An
        // unknown one asserted here (and fell off the end of the function without asserts).
        default: return NID_undef;
    }
}

struct DecodedPublicKeyOKP : public DecodedPublicKey
{
    struct {
        EVP_PKEY* pkey = nullptr;
    } crypto;

    void build(
        PubKeyCrv crv,
        const std::vector<uint8_t>& x
    )
    {
        // COSE crv 6 is Ed25519. OpenSSL wants EVP_PKEY_ED25519, not the COSE id.
        if(crv != PubKeyCrv::ED25519)
        {
            std::cerr << "unsupported OKP curve " << (int32_t)crv << std::endl;
            return;
        }

        EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(
            EVP_PKEY_ED25519,
            nullptr,
            x.data(),
            x.size()
        );

        crypto.pkey = pkey;
    }

    void destroy()
    {
        EVP_PKEY_free(crypto.pkey);
    }
};

struct DecodedPublicKeyEC2 : public DecodedPublicKey
{
    struct {
    EC_KEY* ec_key = nullptr;
    BIGNUM* bn_x = nullptr;
    BIGNUM* bn_y = nullptr;
    EC_POINT* point = nullptr;
    EVP_PKEY* pkey = nullptr;
    } crypto;

    void build(
        PubKeyCrv crv,
        const std::vector<uint8_t>& x,
        const std::vector<uint8_t>& y
    )
    {
        // An unsupported curve leaves pkey null, as for OKP; signature checks then refuse it.
        const int nid = PublicKeyCrvToOpenSSLNid(crv);
        if(nid == NID_undef)
        {
            std::cerr << "unsupported EC2 curve " << (int32_t)crv << std::endl;
            return;
        }
        EC_KEY* ec_key = EC_KEY_new_by_curve_name(nid);
        if(!ec_key)
            return;

        BIGNUM* bn_x = BN_bin2bn(x.data(), x.size(), nullptr);
        BIGNUM* bn_y = BN_bin2bn(y.data(), y.size(), nullptr);

        EC_POINT* point = EC_POINT_new(EC_KEY_get0_group(ec_key));
        EC_POINT_set_affine_coordinates_GFp(
            EC_KEY_get0_group(ec_key),
            point,
            bn_x,
            bn_y,
            nullptr
        );

        EC_KEY_set_public_key(ec_key, point);

        EVP_PKEY* pkey = EVP_PKEY_new();
        EVP_PKEY_assign_EC_KEY(pkey, ec_key);

        crypto.ec_key = ec_key;
        crypto.bn_x = bn_x;
        crypto.bn_y = bn_y;
        crypto.point = point;
        crypto.pkey = pkey;
    }

    void destroy()
    {
        EVP_PKEY_free(crypto.pkey);
        EC_POINT_free(crypto.point);
        BN_free(crypto.bn_x);
        BN_free(crypto.bn_y);
    }
};

struct DecodedPublicKeyRSA : public DecodedPublicKey
{
    struct {
        BIGNUM* n_bn = nullptr;
        BIGNUM* e_bn = nullptr;
        RSA* rsa = nullptr;
        EVP_PKEY* pkey = nullptr;
    } crypto;

    void build(
        std::vector<uint8_t> n,
        std::vector<uint8_t> e
    )
    {
        BIGNUM* n_bn = BN_bin2bn(n.data(), n.size(), nullptr);
        BIGNUM* e_bn = BN_bin2bn(e.data(), e.size(), nullptr);

        RSA* rsa = RSA_new();
        RSA_set0_key(rsa, n_bn, e_bn, nullptr);

        EVP_PKEY* pkey = EVP_PKEY_new();
        EVP_PKEY_assign_RSA(pkey, rsa);

        crypto.n_bn = n_bn;
        crypto.e_bn = e_bn;
        crypto.rsa = rsa;
        crypto.pkey = pkey;
    }

    void destroy()
    {
        // RSA_set0_key and EVP_PKEY_assign_RSA transfer ownership of the
        // BIGNUMs and the RSA object. EVP_PKEY_free releases all of them.
        EVP_PKEY_free(crypto.pkey);
        crypto.pkey = nullptr;
        crypto.rsa = nullptr;
        crypto.n_bn = nullptr;
        crypto.e_bn = nullptr;
    }
};

void destroyPubKey(DecodedPublicKey* pubKey)
{
    assert(pubKey);

    switch(pubKey->kty)
    {
        case PubKeyType::OKP: 
        {
            reinterpret_cast<DecodedPublicKeyOKP*>(pubKey)->destroy();
            break;
        }
        case PubKeyType::EC2:
        {
            reinterpret_cast<DecodedPublicKeyEC2*>(pubKey)->destroy();
            break;
        }
        case PubKeyType::RSA:
        {
            reinterpret_cast<DecodedPublicKeyRSA*>(pubKey)->destroy();
            break;
        }
    }

    delete pubKey;
}

/**
    Attributes:
    `up`: [U]ser was [P]resent
    `uv`: [U]ser was [V]erified
    `be`: [B]ackup [E]ligible
    `bs`: [B]ackup [S]tate
    `at`: [AT]tested credential is included
    `ed`: [E]xtension [D]ata is included
/**/
class AuthenticatorDataFlags
{
private: 
    uint8_t byte;
public:
    AuthenticatorDataFlags(){}
    AuthenticatorDataFlags(uint8_t b) : byte(b) {};

    bool up() { return byte & (1 << 0); }
    bool uv() { return byte & (1 << 2); }
    bool be() { return byte & (1 << 3); }
    bool bs() { return byte & (1 << 4); }
    bool at() { return byte & (1 << 6); }
    bool ed() { return byte & (1 << 7); }
};

/**
    Attributes:
    `aaguid`: A 128-bit identifier indicating the type and vendor of the authenticator
    `credential_id`: The ID of the private/public key pair generated by the authenticator
    `credential_public_key`: The public key generated by the authenticator

/**/
struct AttestedCredentialData
{
    std::array<uint8_t, 16> aaguid;
    std::vector<uint8_t> credentialId;
    std::vector<uint8_t> credentialPublicKey; //in CBOR
};

/**
    Attributes:
    `rp_id_hash`: A SHA-256 hash of the website origin on which the registration or authentication ceremony took place
    `flags`: Properties about the user and registration, where applicable
    `sign_count`: The number of times the credential was used
    (optional) `attested_credential_data`: Information about the credential created during a registration ceremony
    (optional) `extensions`: CBOR-encoded extension data corresponding to extensions specified in the registration or authentication ceremony options
/**/
struct AuthenticatorData
{
    std::array<uint8_t, 32> rpIdHash;
    AuthenticatorDataFlags flags;
    uint32_t signCount = 0;
    AttestedCredentialData attestedCredData;
    std::vector<uint8_t> extensions; //in CBOR
};

/**
    Attributes:
    `fmt`: The attestation statement's format
    `att_stmt`: An attestation statement to be verified according to the format
    `auth_data`: Contextual information provided by authenticator
/**/
// Fields pulled straight out of an attestation statement CBOR map.
struct AttStmtFields
{
    bool isEmpty = true;
    bool hasSig = false;
    bool hasAlg = false;
    bool hasX5c = false;
    bool hasCertInfo = false;
    bool hasPubArea = false;
    bool hasVer = false;
    bool hasResponse = false;
    std::vector<uint8_t> sig;
    int32_t alg = 0;
    std::vector<std::vector<uint8_t>> x5c;
    std::vector<uint8_t> certInfo;
    std::vector<uint8_t> pubArea;
    std::string ver;
    std::vector<uint8_t> response;
};

struct AttestationObject
{
    std::string fmt;
    AuthenticatorData authenticatorData;
    AttStmtFields attStmt;
};

std::string aaguidToString(const std::array<uint8_t, 16>& aaguid)
{
    // 8-4-4-4-12 hex, matching the canonical AAGUID text form.
    std::string hex = bytesToString(aaguid);
    std::string out;
    out.reserve(36);
    out.append(hex, 0, 8);
    out.push_back('-');
    out.append(hex, 8, 4);
    out.push_back('-');
    out.append(hex, 12, 4);
    out.push_back('-');
    out.append(hex, 16, 4);
    out.push_back('-');
    out.append(hex, 20, 12);
    return out;
}

std::vector<uint8_t> generateRandomBytes(int length)
{
    static bool inited = false;
    if(!inited)
    {
        //init random number generator
        srand( time(nullptr) );
        inited = true;
    }

    int mod = length % 4;
    std::vector<uint8_t> raw(length - mod + (mod ? 4 : 0));
    int count = raw.size() / 4;
    for(int c = 0; c < count; ++c)
    {
        int r = rand();
        *(uint32_t*)(raw.data() + c * 4) = *(uint32_t*)&r;
    }
    return std::vector<uint8_t>(raw.begin(), raw.begin() + length);
}

std::array<uint8_t, SHA256_DIGEST_LENGTH> sha256(const std::string& str)
{
    std::array<uint8_t, SHA256_DIGEST_LENGTH> hash;
    SHA256_CTX sha256;
    SHA256_Init(&sha256);
    SHA256_Update(&sha256, str.c_str(), str.size());
    SHA256_Final(hash.data(), &sha256);
    return hash;
}

size_t getCBORByteSize(const char* data, size_t len)
{
    struct cbor_load_result result;
    cbor_item_t* cbor = cbor_load((cbor_data)data, len, &result);
    if(result.error.code != CBOR_ERR_NONE || !cbor)
        return 0;

    size_t res = cbor_serialized_size(cbor);

    cbor_decref(&cbor);

    return res;
}

size_t getCBORByteSize(const std::string& CBORStr)
{
    return getCBORByteSize(CBORStr.data(), CBORStr.size());
}

int64_t cborGetInt64(cbor_item_t* i)
{
    return -(int64_t)cbor_get_int(i) - 1;
}

// Owns one top-level libcbor item. Map lookups below borrow children.
struct CborRoot
{
    cbor_item_t* item = nullptr;

    CborRoot() = default;
    ~CborRoot() { reset(); }
    CborRoot(const CborRoot&) = delete;
    CborRoot& operator=(const CborRoot&) = delete;

    void reset()
    {
        if(item)
            cbor_decref(&item);
        item = nullptr;
    }

    bool load(std::span<const uint8_t> bytes)
    {
        reset();
        struct cbor_load_result result;
        cbor_item_t* loaded = cbor_load((cbor_data)bytes.data(), bytes.size(), &result);
        if(result.error.code != CBOR_ERR_NONE || !loaded)
        {
            if(loaded)
                cbor_decref(&loaded);
            return false;
        }
        item = loaded;
        if(debugPrint)
            cbor_describe(item, stdout);
        return true;
    }
};

bool cborKeyIs(cbor_item_t* key, const char* want)
{
    if(!key || !cbor_isa_string(key))
        return false;
    size_t n = cbor_string_length(key);
    size_t wantLen = std::strlen(want);
    return n == wantLen && std::memcmp(cbor_string_handle(key), want, n) == 0;
}

bool cborKeyIs(cbor_item_t* key, int64_t want)
{
    if(!key)
        return false;
    if(cbor_isa_uint(key))
        return (int64_t)cbor_get_int(key) == want;
    if(cbor_isa_negint(key))
        return cborGetInt64(key) == want;
    return false;
}

cbor_item_t* mapGet(cbor_item_t* map, const char* key)
{
    if(!map || !cbor_isa_map(map))
        return nullptr;
    cbor_pair* pairs = cbor_map_handle(map);
    size_t n = cbor_map_size(map);
    for(size_t i = 0; i < n; ++i)
    {
        if(cborKeyIs(pairs[i].key, key))
            return pairs[i].value;
    }
    return nullptr;
}

cbor_item_t* mapGet(cbor_item_t* map, int64_t key)
{
    if(!map || !cbor_isa_map(map))
        return nullptr;
    cbor_pair* pairs = cbor_map_handle(map);
    size_t n = cbor_map_size(map);
    for(size_t i = 0; i < n; ++i)
    {
        if(cborKeyIs(pairs[i].key, key))
            return pairs[i].value;
    }
    return nullptr;
}

bool bytesOf(cbor_item_t* value, std::vector<uint8_t>& out)
{
    if(!value || !cbor_isa_bytestring(value))
        return false;
    size_t n = cbor_bytestring_length(value);
    uint8_t* data = cbor_bytestring_handle(value);
    out.assign(data, data + n);
    return true;
}

bool textOf(cbor_item_t* value, std::string& out)
{
    if(!value || !cbor_isa_string(value))
        return false;
    out.assign((const char*)cbor_string_handle(value), cbor_string_length(value));
    return true;
}

bool intOf(cbor_item_t* value, int64_t& out)
{
    if(!value)
        return false;
    if(cbor_isa_uint(value))
    {
        out = (int64_t)cbor_get_int(value);
        return true;
    }
    if(cbor_isa_negint(value))
    {
        out = cborGetInt64(value);
        return true;
    }
    return false;
}

bool byteArrayOf(cbor_item_t* value, std::vector<std::vector<uint8_t>>& out)
{
    if(!value || !cbor_isa_array(value))
        return false;
    size_t n = cbor_array_size(value);
    out.clear();
    out.reserve(n);
    for(size_t i = 0; i < n; ++i)
    {
        cbor_item_t* entry = cbor_array_get(value, i);
        std::vector<uint8_t> der;
        bool ok = bytesOf(entry, der);
        if(entry)
            cbor_decref(&entry);
        if(!ok)
            return false;
        out.push_back(std::move(der));
    }
    return true;
}

struct CosePublicKey
{
    int32_t kty = 0;
    int32_t alg = 0;
    int32_t crv = 0;
    bool hasCrv = false;
    std::vector<uint8_t> x;
    std::vector<uint8_t> y;
    std::vector<uint8_t> n;
    std::vector<uint8_t> e;
};

bool readCosePublicKey(std::span<const uint8_t> key, CosePublicKey& out)
{
    CborRoot root;
    if(!root.load(key) || !cbor_isa_map(root.item))
        return false;

    int64_t kty = 0;
    int64_t alg = 0;
    if(!intOf(mapGet(root.item, (int64_t)COSEKey::KTY), kty) || !intOf(mapGet(root.item, (int64_t)COSEKey::ALG), alg))
        return false;
    out.kty = (int32_t)kty;
    out.alg = (int32_t)alg;

    int64_t crv = 0;
    if(intOf(mapGet(root.item, (int64_t)COSEKey::CRV), crv))
    {
        out.crv = (int32_t)crv;
        out.hasCrv = true;
    }

    if(out.kty == (int32_t)PubKeyType::RSA)
    {
        return bytesOf(mapGet(root.item, (int64_t)COSEKey::N), out.n)
            && bytesOf(mapGet(root.item, (int64_t)COSEKey::E), out.e);
    }

    if(!bytesOf(mapGet(root.item, (int64_t)COSEKey::X), out.x))
        return false;
    if(out.kty == (int32_t)PubKeyType::EC2)
        return bytesOf(mapGet(root.item, (int64_t)COSEKey::Y), out.y);
    return out.kty == (int32_t)PubKeyType::OKP;
}

bool readAttStmt(cbor_item_t* map, AttStmtFields& out)
{
    out = AttStmtFields();
    if(!map)
        return true;
    if(!cbor_isa_map(map))
        return false;
    out.isEmpty = cbor_map_size(map) == 0;

    cbor_item_t* sig = mapGet(map, "sig");
    if(sig)
    {
        if(!bytesOf(sig, out.sig))
            return false;
        out.hasSig = true;
    }
    cbor_item_t* alg = mapGet(map, "alg");
    if(alg)
    {
        int64_t value = 0;
        if(!intOf(alg, value))
            return false;
        out.alg = (int32_t)value;
        out.hasAlg = true;
    }
    cbor_item_t* x5c = mapGet(map, "x5c");
    if(x5c)
    {
        if(!byteArrayOf(x5c, out.x5c))
            return false;
        out.hasX5c = true;
    }
    cbor_item_t* certInfo = mapGet(map, "certInfo");
    if(certInfo)
    {
        if(!bytesOf(certInfo, out.certInfo))
            return false;
        out.hasCertInfo = true;
    }
    cbor_item_t* pubArea = mapGet(map, "pubArea");
    if(pubArea)
    {
        if(!bytesOf(pubArea, out.pubArea))
            return false;
        out.hasPubArea = true;
    }
    cbor_item_t* ver = mapGet(map, "ver");
    if(ver)
    {
        if(!textOf(ver, out.ver))
            return false;
        out.hasVer = true;
    }
    cbor_item_t* response = mapGet(map, "response");
    if(response)
    {
        if(!bytesOf(response, out.response))
            return false;
        out.hasResponse = true;
    }
    return true;
}

bool readAttestationObject(std::span<const uint8_t> bytes, std::string& fmt, std::vector<uint8_t>& authData, AttStmtFields& attStmt)
{
    CborRoot root;
    if(!root.load(bytes) || !cbor_isa_map(root.item))
        return false;
    if(!textOf(mapGet(root.item, "fmt"), fmt) || !bytesOf(mapGet(root.item, "authData"), authData))
        return false;
    return readAttStmt(mapGet(root.item, "attStmt"), attStmt);
}

std::vector<uint8_t> decodeBase64UrlBytes(const std::string& in)
{
    std::string normalised = normalizeBase64(in);
    std::vector<uint8_t> out(normalised.size());
    size_t size = out.size();
    int res = base64_decode(normalised.data(), normalised.size(), (char*)out.data(), &size, 0);
    if(res != 1)
        return {};
    out.resize(size);
    return out;
}

AuthenticatorData parseAuthenticatorData(const std::vector<uint8_t>& authData)
{
    AuthenticatorData ad;

    // offset + count <= size, without wrapping. Callers treat a default
    // AuthenticatorData (zero rpId hash, empty credential id) as parse failure.
    size_t offset = 0;
    auto fits = [&](size_t count) -> bool
    {
        return count <= authData.size() && offset <= authData.size() - count;
    };

    if(!fits(37))
    { 
        std::cerr << "auth data too small: " << authData.size() << std::endl;
        return {};
    }

    std::array<uint8_t, 32> rpIdHash;
    std::copy(authData.begin() + offset, authData.begin() + offset + 32, rpIdHash.begin());
    offset += 32;

    uint8_t flagBytes = authData[offset];
    offset += 1;

    uint32_t signCount = 0;
    std::memcpy(&signCount, authData.data() + offset, sizeof(signCount));
    signCount = swapEndianness(signCount);
    offset += 4;

    AuthenticatorDataFlags flags(flagBytes);

    ad.rpIdHash = rpIdHash;
    ad.flags = flags;
    ad.signCount = signCount;

    if(flags.at())
    {
        // Attested credential data is variable-length. Bound every read.
        // The EdDSA workaround below edits a copy; authData is const.
        if(!fits(16))
        {
            std::cerr << "auth data too small for aaguid" << std::endl;
            return {};
        }
        std::array<uint8_t, 16> aaguid;
        std::copy(authData.begin() + offset, authData.begin() + offset + 16, aaguid.begin());
        offset += 16;

        if(!fits(2))
        {
            std::cerr << "auth data too small for credential id length" << std::endl;
            return {};
        }
        uint16_t credentialIdLen = 0;
        std::memcpy(&credentialIdLen, authData.data() + offset, sizeof(credentialIdLen));
        credentialIdLen = swapEndianness(credentialIdLen);
        offset += 2;

        if(!fits(credentialIdLen))
        {
            std::cerr << "credential id length runs past authenticator data" << std::endl;
            return {};
        }
        std::vector<uint8_t> credentialId(authData.begin() + offset, authData.begin() + offset + credentialIdLen);
        offset += credentialIdLen;

        /**
        Some authenticators incorrectly compose authData when using EdDSA for their public keys.
        A CBOR "Map of 3 items" (0xA3) should be "Map of 4 items" (0xA4), and if we manually adjust
        the single byte there's a good chance the authData can be correctly parsed. Let's try to
        detect when this happens and gracefully handle it.
        /**/
        std::array<uint8_t, 17> badEddsaCbor = {
            0xa3, 0x01, 0x63, 0x4f, 0x4b, 0x50, 0x03, 0x27, 0x20, 0x67, 0x45, 0x64, 0x32, 0x35, 0x35, 0x31, 0x39
        };

        std::vector<uint8_t> credentialPublicKey(authData.begin() + offset, authData.end());
        if(credentialPublicKey.size() >= badEddsaCbor.size())
        {
            std::array<uint8_t, 17> candidateArray;
            std::copy(credentialPublicKey.begin(), credentialPublicKey.begin() + badEddsaCbor.size(), candidateArray.begin());
            if(badEddsaCbor == candidateArray)
            {
                //the dark side of coding is a pathway to many abilites some consider to be... unnatural
                credentialPublicKey[0] = 0xa4;
            }
        }

        size_t publicKeyCborSize = 0;
        if(!credentialPublicKey.empty())
            publicKeyCborSize = getCBORByteSize((const char*)credentialPublicKey.data(), credentialPublicKey.size());
        if(publicKeyCborSize == 0 || publicKeyCborSize > credentialPublicKey.size())
        {
            std::cerr << "auth data credential public key is truncated" << std::endl;
            return {};
        }

        ad.attestedCredData = {
            aaguid, credentialId, std::vector<uint8_t>(credentialPublicKey.begin(), credentialPublicKey.begin() + publicKeyCborSize)
        };

        offset += publicKeyCborSize;
    }

    if(flags.ed())
    {
        if(!fits(1))
        {
            std::cerr << "auth data extensions are truncated" << std::endl;
            return {};
        }
        size_t extensionCborSize = getCBORByteSize((const char*)authData.data() + offset, authData.size() - offset);
        if(extensionCborSize == 0 || !fits(extensionCborSize))
        {
            std::cerr << "auth data extensions are truncated" << std::endl;
            return {};
        }

        ad.extensions = std::vector<uint8_t>(authData.begin() + offset, authData.begin() + offset + extensionCborSize);
        offset += extensionCborSize;
    }

    if(offset < authData.size())
    {
        std::cerr << "leftover bytes detected while parsing authenticator data" << std::endl;
    }

    return ad;
}

bool decodeCredentialPublicKey(
    const std::vector<uint8_t>& key, //in cbor
    DecodedPublicKey** decodedKey //caller needs to destroy/free this
)
{
    assert(decodedKey);

    // Uncompressed P-256 point: 0x04 || X(32) || Y(32). Older U2F keys send this instead of COSE.
    if(key.size() == 65 && key[0] == 0x04)
    {
        //special case for older Fido devices
        DecodedPublicKeyEC2* keyPtr = new DecodedPublicKeyEC2();
        keyPtr->kty = PubKeyType::EC2;
        keyPtr->alg = PubKeyAlg::ECDSA_SHA_256;
        keyPtr->build(
            PubKeyCrv::P256,
            std::vector<uint8_t>(key.begin()+1, key.begin()+33),
            std::vector<uint8_t>(key.begin()+33, key.begin()+65)
        );
        *decodedKey = keyPtr;
        return true;
    }

    CosePublicKey cose;
    if(!readCosePublicKey(key, cose))
        return false;

    PubKeyType kty = (PubKeyType)cose.kty;
    PubKeyAlg alg = (PubKeyAlg)cose.alg;

    if(kty == PubKeyType::OKP)
    {
        DecodedPublicKeyOKP* keyPtr = new DecodedPublicKeyOKP();
        keyPtr->kty = kty;
        keyPtr->alg = alg;
        keyPtr->build((PubKeyCrv)cose.crv, cose.x);
        *decodedKey = keyPtr;
    }
    else if(kty == PubKeyType::EC2)
    {
        DecodedPublicKeyEC2* keyPtr = new DecodedPublicKeyEC2();
        keyPtr->kty = kty;
        keyPtr->alg = alg;
        keyPtr->build((PubKeyCrv)cose.crv, cose.x, cose.y);
        *decodedKey = keyPtr;
    }
    else if(kty == PubKeyType::RSA)
    {
        DecodedPublicKeyRSA* keyPtr = new DecodedPublicKeyRSA();
        keyPtr->kty = kty;
        keyPtr->alg = alg;
        keyPtr->build(cose.n, cose.e);
        *decodedKey = keyPtr;
    }
    else
    {
        return false;
    }

    return true;
}

// WebAuthn Level 3 removed token binding. If a client still sends the object,
// accept only the historical statuses "supported" and "present". A non-object
// value (the old "unused" string) is ignored. The binding id is not checked.
bool tokenBindingOk(const json& clientData)
{
    if(!clientData.contains("tokenBinding") || !clientData["tokenBinding"].is_object())
        return true;
    std::string status = clientData["tokenBinding"].value("status", std::string());
    if(status == "supported" || status == "present")
        return true;
    std::cerr << "unexpected tokenBinding status " << status << std::endl;
    return false;
}

const EVP_MD* digestForAlg(PubKeyAlg alg)
{
    switch(alg)
    {
        case PubKeyAlg::ECDSA_SHA_256:
        case PubKeyAlg::RSASSA_PKCS1_v1_5_SHA_256:
        case PubKeyAlg::RSASSA_PSS_SHA_256:
            return EVP_sha256();
        case PubKeyAlg::ECDSA_SHA_384:
        case PubKeyAlg::RSASSA_PKCS1_v1_5_SHA_384:
        case PubKeyAlg::RSASSA_PSS_SHA_384:
            return EVP_sha384();
        case PubKeyAlg::ECDSA_SHA_512:
        case PubKeyAlg::RSASSA_PKCS1_v1_5_SHA_512:
        case PubKeyAlg::RSASSA_PSS_SHA_512:
            return EVP_sha512();
        case PubKeyAlg::RSASSA_PKCS1_v1_5_SHA_1:
            // Not advertised for new credentials. TPM attestation fixtures
            // still sign certInfo with this alg, so verification has to
            // understand it.
            return EVP_sha1();
        case PubKeyAlg::EDDSA:
            return nullptr;
    }
    return nullptr;
}

bool isRsaPss(PubKeyAlg alg)
{
    return alg == PubKeyAlg::RSASSA_PSS_SHA_256
        || alg == PubKeyAlg::RSASSA_PSS_SHA_384
        || alg == PubKeyAlg::RSASSA_PSS_SHA_512;
}

bool isRsaPkcs1(PubKeyAlg alg)
{
    return alg == PubKeyAlg::RSASSA_PKCS1_v1_5_SHA_256
        || alg == PubKeyAlg::RSASSA_PKCS1_v1_5_SHA_384
        || alg == PubKeyAlg::RSASSA_PKCS1_v1_5_SHA_512
        || alg == PubKeyAlg::RSASSA_PKCS1_v1_5_SHA_1;
}

bool verifySignatureEvp(
    EVP_PKEY* pkey,
    PubKeyAlg alg,
    const uint8_t* signature,
    size_t signatureLen,
    const uint8_t* data,
    size_t dataLen
)
{
    if(!pkey)
    {
        std::cerr << "missing public key for signature verification" << std::endl;
        return false;
    }

    const EVP_MD* md = digestForAlg(alg);
    if(alg != PubKeyAlg::EDDSA && !md)
    {
        std::cerr << "unsupported public key algo " << (int32_t)alg << std::endl;
        return false;
    }

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if(!ctx)
        return false;

    int init = EVP_DigestVerifyInit(ctx, nullptr, md, nullptr, pkey);
    if(init != 1)
    {
        std::cerr << "EVP_DigestVerifyInit failed" << std::endl;
        ERR_print_errors_fp(stderr);
        EVP_MD_CTX_free(ctx);
        return false;
    }

    if(isRsaPkcs1(alg) || isRsaPss(alg))
    {
        EVP_PKEY_CTX* pctx = EVP_MD_CTX_pkey_ctx(ctx);
        if(!pctx)
        {
            EVP_MD_CTX_free(ctx);
            return false;
        }
        int pad = isRsaPss(alg) ? RSA_PKCS1_PSS_PADDING : RSA_PKCS1_PADDING;
        if(EVP_PKEY_CTX_set_rsa_padding(pctx, pad) <= 0)
        {
            std::cerr << "failed to set RSA padding" << std::endl;
            EVP_MD_CTX_free(ctx);
            return false;
        }
        if(isRsaPss(alg))
        {
            if(EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_AUTO) <= 0)
            {
                std::cerr << "failed to set RSA-PSS salt length" << std::endl;
                EVP_MD_CTX_free(ctx);
                return false;
            }
        }
    }

    int ret = EVP_DigestVerify(ctx, signature, signatureLen, data, dataLen);
    EVP_MD_CTX_free(ctx);

    if(ret == 1)
        return true;
    if(ret == 0)
        return false;

    std::cerr << "error verifying signature" << std::endl;
    ERR_print_errors_fp(stderr);
    return false;
}

bool verifySignature(
    const DecodedPublicKey* decodedCredentialPublicKey,
    const std::vector<uint8_t>& signature,
    const std::vector<uint8_t>& signedData
)
{
    if(!decodedCredentialPublicKey)
    {
        std::cerr << "missing decoded public key" << std::endl;
        return false;
    }

    PubKeyAlg alg = decodedCredentialPublicKey->alg;
    EVP_PKEY* pkey = nullptr;
    switch(decodedCredentialPublicKey->kty)
    {
        case PubKeyType::EC2:
            pkey = reinterpret_cast<const DecodedPublicKeyEC2*>(decodedCredentialPublicKey)->crypto.pkey;
            break;
        case PubKeyType::RSA:
            pkey = reinterpret_cast<const DecodedPublicKeyRSA*>(decodedCredentialPublicKey)->crypto.pkey;
            break;
        case PubKeyType::OKP:
            pkey = reinterpret_cast<const DecodedPublicKeyOKP*>(decodedCredentialPublicKey)->crypto.pkey;
            break;
    }

    return verifySignatureEvp(
        pkey,
        alg,
        (const uint8_t*)signature.data(),
        signature.size(),
        signedData.data(),
        signedData.size()
    );
}

struct ParsedX509
{
    X509* cert = nullptr;
    EVP_PKEY* pkey = nullptr;

    ~ParsedX509()
    {
        EVP_PKEY_free(pkey);
        X509_free(cert);
    }

    ParsedX509() = default;
    ParsedX509(const ParsedX509&) = delete;
    ParsedX509& operator=(const ParsedX509&) = delete;
};

bool parseDerCert(const std::vector<uint8_t>& der, ParsedX509& out)
{
    const unsigned char* p = der.data();
    out.cert = d2i_X509(nullptr, &p, (long)der.size());
    if(!out.cert)
    {
        std::cerr << "failed to parse x5c certificate" << std::endl;
        return false;
    }
    out.pkey = X509_get_pubkey(out.cert);
    if(!out.pkey)
    {
        std::cerr << "certificate has no public key" << std::endl;
        return false;
    }
    return true;
}

// Empty pemRoots skips the chain check (packed, fido-u2f, tpm). A non-empty
// list must validate leaf-to-root. certTime 0 means "now".
bool validateCertificateChain(
    const std::vector<std::vector<uint8_t>>& x5c,
    const std::vector<std::string>& pemRoots,
    std::time_t certTime
)
{
    if(pemRoots.empty())
        return true;

    if(x5c.empty())
    {
        std::cerr << "x5c was empty" << std::endl;
        return false;
    }

    X509_STORE* store = X509_STORE_new();
    if(!store)
        return false;

    bool rootsOk = true;
    for(const std::string& pem : pemRoots)
    {
        BIO* bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
        if(!bio)
        {
            rootsOk = false;
            break;
        }
        X509* root = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
        BIO_free(bio);
        if(!root || X509_STORE_add_cert(store, root) != 1)
        {
            std::cerr << "could not prepare root cert" << std::endl;
            X509_free(root);
            rootsOk = false;
            break;
        }
        X509_free(root);
    }

    ParsedX509 leaf;
    STACK_OF(X509)* chain = sk_X509_new_null();
    if(rootsOk)
        rootsOk = parseDerCert(x5c[0], leaf) && chain;

    if(rootsOk)
    {
        for(size_t i = 1; i < x5c.size(); ++i)
        {
            const unsigned char* p = x5c[i].data();
            X509* mid = d2i_X509(nullptr, &p, (long)x5c[i].size());
            if(!mid || sk_X509_push(chain, mid) == 0)
            {
                std::cerr << "could not prepare intermediate cert" << std::endl;
                X509_free(mid);
                rootsOk = false;
                break;
            }
        }
    }

    bool verified = false;
    if(rootsOk)
    {
        X509_STORE_CTX* ctx = X509_STORE_CTX_new();
        if(ctx && X509_STORE_CTX_init(ctx, store, leaf.cert, chain) == 1)
        {
            if(certTime != 0)
            {
                X509_VERIFY_PARAM* param = X509_STORE_CTX_get0_param(ctx);
                X509_VERIFY_PARAM_set_time(param, certTime);
            }
            verified = X509_verify_cert(ctx) == 1;
            if(!verified)
                std::cerr << "certificate chain could not be validated" << std::endl;
        }
        X509_STORE_CTX_free(ctx);
    }

    sk_X509_pop_free(chain, X509_free);
    X509_STORE_free(store);
    return verified;
}

bool spkiEqual(EVP_PKEY* a, EVP_PKEY* b)
{
    if(!a || !b)
        return false;
    int lenA = i2d_PUBKEY(a, nullptr);
    int lenB = i2d_PUBKEY(b, nullptr);
    if(lenA <= 0 || lenA != lenB)
        return false;
    std::vector<unsigned char> bufA((size_t)lenA);
    std::vector<unsigned char> bufB((size_t)lenB);
    unsigned char* pA = bufA.data();
    unsigned char* pB = bufB.data();
    if(i2d_PUBKEY(a, &pA) != lenA || i2d_PUBKEY(b, &pB) != lenB)
        return false;
    return bufA == bufB;
}

std::vector<uint8_t> sha256Bytes(const uint8_t* data, size_t len)
{
    std::vector<uint8_t> hash(SHA256_DIGEST_LENGTH);
    SHA256(data, len, hash.data());
    return hash;
}

std::vector<uint8_t> sha256Bytes(const std::vector<uint8_t>& data)
{
    return sha256Bytes(data.data(), data.size());
}

bool pemMatchesDer(const std::string& pem, const std::vector<uint8_t>& der)
{
    BIO* bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
    if(!bio)
        return false;
    X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if(!cert)
        return false;
    unsigned char* out = nullptr;
    int len = i2d_X509(cert, &out);
    X509_free(cert);
    bool eq = len == (int)der.size() && out && std::memcmp(out, der.data(), der.size()) == 0;
    OPENSSL_free(out);
    return eq;
}

bool derIsKnownRoot(const std::vector<uint8_t>& der, const std::vector<std::string>& pemRoots)
{
    for(const std::string& pem : pemRoots)
    {
        if(pemMatchesDer(pem, der))
            return true;
    }
    return false;
}

bool verifyPacked(
    const AttStmtFields& attStmt,
    const std::vector<uint8_t>& authData,
    const std::string& clientDataJSONStr,
    const std::vector<uint8_t>& credentialPublicKey,
    const std::vector<std::string>& pemRoots,
    std::time_t certTime
)
{
    if(!attStmt.hasSig || !attStmt.hasAlg)
    {
        std::cerr << "packed attestation missing sig or alg" << std::endl;
        return false;
    }

    const std::vector<uint8_t>& sig = attStmt.sig;
    PubKeyAlg alg = (PubKeyAlg)attStmt.alg;

    auto clientHash = sha256(clientDataJSONStr);
    std::vector<uint8_t> verificationData = authData;
    verificationData.insert(verificationData.end(), clientHash.begin(), clientHash.end());

    if(attStmt.hasX5c)
    {
        const std::vector<std::vector<uint8_t>>& x5c = attStmt.x5c;
        if(x5c.empty())
            return false;
        if(!validateCertificateChain(x5c, pemRoots, certTime))
            return false;
        ParsedX509 leaf;
        if(!parseDerCert(x5c[0], leaf))
            return false;
        if(!verifySignatureEvp(leaf.pkey, alg, sig.data(), sig.size(), verificationData.data(), verificationData.size()))
        {
            std::cerr << "could not verify packed attestation signature" << std::endl;
            return false;
        }
        return true;
    }

    DecodedPublicKey* decoded = nullptr;
    if(!decodeCredentialPublicKey(credentialPublicKey, &decoded) || !decoded)
        return false;
    if(decoded->alg != alg)
    {
        std::cerr << "self attestation alg does not match credential alg" << std::endl;
        destroyPubKey(decoded);
        return false;
    }
    bool ok = verifySignature(decoded, sig, verificationData);
    destroyPubKey(decoded);
    if(!ok)
        std::cerr << "could not verify packed self attestation signature" << std::endl;
    return ok;
}

bool verifyFidoU2f(
    const AttStmtFields& attStmt,
    const std::array<uint8_t, 32>& rpIdHash,
    const std::array<uint8_t, 16>& aaguid,
    const std::vector<uint8_t>& credentialId,
    const std::vector<uint8_t>& credentialPublicKey,
    const std::string& clientDataJSONStr,
    const std::vector<std::string>& pemRoots,
    std::time_t certTime
)
{
    if(!attStmt.hasSig || !attStmt.hasX5c)
    {
        std::cerr << "fido-u2f attestation missing sig or x5c" << std::endl;
        return false;
    }

    const std::vector<std::vector<uint8_t>>& x5c = attStmt.x5c;
    if(x5c.size() != 1)
    {
        std::cerr << "fido-u2f x5c must contain one certificate" << std::endl;
        return false;
    }

    if(!validateCertificateChain(x5c, pemRoots, certTime))
        return false;

    for(uint8_t b : aaguid)
    {
        if(b != 0)
        {
            std::cerr << "fido-u2f AAGUID was not all zeroes" << std::endl;
            return false;
        }
    }

    CosePublicKey cose;
    if(!readCosePublicKey(credentialPublicKey, cose) || cose.kty != (int32_t)PubKeyType::EC2)
    {
        std::cerr << "fido-u2f credential public key was not EC2" << std::endl;
        return false;
    }
    const std::vector<uint8_t>& x = cose.x;
    const std::vector<uint8_t>& y = cose.y;

    ParsedX509 leaf;
    if(!parseDerCert(x5c[0], leaf))
        return false;
    if(EVP_PKEY_id(leaf.pkey) != EVP_PKEY_EC)
    {
        std::cerr << "fido-u2f leaf cert was not EC" << std::endl;
        return false;
    }
    const EC_KEY* ec = EVP_PKEY_get0_EC_KEY(leaf.pkey);
    if(!ec || EC_GROUP_get_curve_name(EC_KEY_get0_group(ec)) != NID_X9_62_prime256v1)
    {
        std::cerr << "fido-u2f leaf cert did not use P-256" << std::endl;
        return false;
    }

    // FIDO U2F signature base (WebAuthn fido-u2f):
    // 0x00 (reserved) || rpIdHash || clientDataHash || credentialId || 0x04 (uncompressed point) || x || y
    auto clientHash = sha256(clientDataJSONStr);
    std::vector<uint8_t> verificationData;
    verificationData.push_back(0x00);
    verificationData.insert(verificationData.end(), rpIdHash.begin(), rpIdHash.end());
    verificationData.insert(verificationData.end(), clientHash.begin(), clientHash.end());
    verificationData.insert(verificationData.end(), credentialId.begin(), credentialId.end());
    verificationData.push_back(0x04);
    verificationData.insert(verificationData.end(), x.begin(), x.end());
    verificationData.insert(verificationData.end(), y.begin(), y.end());

    const std::vector<uint8_t>& sig = attStmt.sig;
    if(!verifySignatureEvp(
            leaf.pkey,
            PubKeyAlg::ECDSA_SHA_256,
            sig.data(),
            sig.size(),
            verificationData.data(),
            verificationData.size()))
    {
        std::cerr << "could not verify fido-u2f attestation signature" << std::endl;
        return false;
    }
    return true;
}

bool verifyApple(
    const AttStmtFields& attStmt,
    const std::vector<uint8_t>& authData,
    const std::string& clientDataJSONStr,
    const std::vector<uint8_t>& credentialPublicKey,
    const std::vector<std::string>& pemRoots,
    std::time_t certTime
)
{
    if(!attStmt.hasX5c || attStmt.x5c.empty())
    {
        std::cerr << "apple attestation missing x5c" << std::endl;
        return false;
    }
    const std::vector<std::vector<uint8_t>>& x5c = attStmt.x5c;
    if(pemRoots.empty())
    {
        std::cerr << "apple attestation requires a configured root" << std::endl;
        return false;
    }
    if(!validateCertificateChain(x5c, pemRoots, certTime))
        return false;

    auto clientHash = sha256(clientDataJSONStr);
    std::vector<uint8_t> nonceInput = authData;
    nonceInput.insert(nonceInput.end(), clientHash.begin(), clientHash.end());
    auto nonce = sha256Bytes(nonceInput);

    ParsedX509 leaf;
    if(!parseDerCert(x5c[0], leaf))
        return false;

    // Apple anonymous attestation extension (WebAuthn apple format).
    ASN1_OBJECT* oid = OBJ_txt2obj("1.2.840.113635.100.8.2", 1);
    int extIndex = X509_get_ext_by_OBJ(leaf.cert, oid, -1);
    ASN1_OBJECT_free(oid);
    if(extIndex < 0)
    {
        std::cerr << "apple certificate missing nonce extension" << std::endl;
        return false;
    }
    X509_EXTENSION* ext = X509_get_ext(leaf.cert, extIndex);
    ASN1_OCTET_STRING* extData = X509_EXTENSION_get_data(ext);
    // Extension value is a SEQUENCE wrapping a context-specific OCTET STRING.
    // Nonce starts after 0x30 0x24 (SEQUENCE, 36 bytes) 0xA1 0x22 (tag 1, 34 bytes)
    // 0x04 0x20 (OCTET STRING, 32 bytes).
    const unsigned char* raw = ASN1_STRING_get0_data(extData);
    int rawLen = ASN1_STRING_length(extData);
    constexpr int kAppleNonceHeader = 6;
    if(!raw || rawLen < kAppleNonceHeader + SHA256_DIGEST_LENGTH)
    {
        std::cerr << "apple certificate nonce was truncated" << std::endl;
        return false;
    }
    if(std::memcmp(raw + kAppleNonceHeader, nonce.data(), SHA256_DIGEST_LENGTH) != 0)
    {
        std::cerr << "apple certificate nonce was not the expected value" << std::endl;
        return false;
    }

    DecodedPublicKey* decoded = nullptr;
    if(!decodeCredentialPublicKey(credentialPublicKey, &decoded) || !decoded)
        return false;
    EVP_PKEY* credKey = nullptr;
    if(decoded->kty == PubKeyType::EC2)
        credKey = reinterpret_cast<DecodedPublicKeyEC2*>(decoded)->crypto.pkey;
    bool match = spkiEqual(leaf.pkey, credKey);
    destroyPubKey(decoded);
    if(!match)
    {
        std::cerr << "apple certificate public key did not match credential public key" << std::endl;
        return false;
    }
    return true;
}

uint16_t readBe16(const std::vector<uint8_t>& v, size_t off)
{
    return (uint16_t)((v[off] << 8) | v[off + 1]);
}

bool readSlice(const std::vector<uint8_t>& v, size_t& off, size_t n, std::vector<uint8_t>& out)
{
    if(off + n > v.size())
        return false;
    out.assign(v.begin() + (std::ptrdiff_t)off, v.begin() + (std::ptrdiff_t)(off + n));
    off += n;
    return true;
}

const EVP_MD* tpmHash(uint16_t nameAlg)
{
    // TPM_ALG_SHA1 = 0x0004, SHA256 = 0x000B, SHA384 = 0x000C, SHA512 = 0x000D.
    // Used only to hash pubArea / extraData, not to accept a SHA-1 signature.
    if(nameAlg == 0x0004)
        return EVP_sha1();
    if(nameAlg == 0x000B)
        return EVP_sha256();
    if(nameAlg == 0x000C)
        return EVP_sha384();
    if(nameAlg == 0x000D)
        return EVP_sha512();
    return nullptr;
}

std::vector<uint8_t> hashWith(const EVP_MD* md, const uint8_t* data, size_t len)
{
    std::vector<uint8_t> out(EVP_MD_size(md));
    unsigned int outLen = 0;
    EVP_Digest(data, len, out.data(), &outLen, md, nullptr);
    out.resize(outLen);
    return out;
}

bool knownTpmManufacturer(const std::string& id)
{
    // id is like "id:494E5443". Compare the hex body, case-insensitive.
    if(id.size() < 4)
        return false;
    std::string hex = id.substr(3);
    for(char& c : hex)
    {
        if(c >= 'a' && c <= 'f')
            c = (char)(c - 'a' + 'A');
    }
    // TCG TPM vendor ids: four ASCII bytes, NUL-padded. Same set as
    // py_webauthn TPM_MANUFACTURERS. The certificate SAN is "id:" plus this hex.
    static const char* kIds[] = {
        "414D4400", // AMD
        "414E5400", // ANT
        "41544D4C", // ATML
        "4252434D", // BRCM
        "4353434F", // CSCO
        "464C5953", // FLYS
        "524F4343", // ROCC
        "474F4F47", // GOOG
        "48504900", // HPI
        "48504500", // HPE
        "48495349", // HISI
        "49424D00", // IBM
        "49465800", // IFX  (Infineon)
        "494E5443", // INTC (Intel)
        "4C454E00", // LEN  (Lenovo)
        "4D534654", // MSFT (Microsoft)
        "4E534D20", // NSM
        "4E545A00", // NTZ
        "4E534700", // NSG
        "4E544300", // NTC  (Nuvoton)
        "51434F4D", // QCOM (Qualcomm)
        "534D534E", // SMSN (Samsung)
        "53454345", // SECE
        "534E5300", // SNS
        "534D5343", // SMSC
        "53544D20", // STM  (STMicroelectronics)
        "54584E00", // TXN  (Texas Instruments)
        "57454300", // WEC  (Winbond)
        "5345414C"  // SEAL
    };
    for(const char* known : kIds)
    {
        if(hex == known)
            return true;
    }
    return false;
}

bool tpmSanOk(X509* cert)
{
    GENERAL_NAMES* names = (GENERAL_NAMES*)X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr);
    if(!names)
    {
        std::cerr << "tpm certificate missing subject alt name" << std::endl;
        return false;
    }

    bool haveMfr = false;
    bool haveModel = false;
    bool haveVer = false;
    bool mfrKnown = false;
    for(int i = 0; i < sk_GENERAL_NAME_num(names); ++i)
    {
        GENERAL_NAME* gn = sk_GENERAL_NAME_value(names, i);
        if(gn->type != GEN_DIRNAME)
            continue;
        X509_NAME* dn = gn->d.directoryName;
        for(int e = 0; e < X509_NAME_entry_count(dn); ++e)
        {
            X509_NAME_ENTRY* ent = X509_NAME_get_entry(dn, e);
            char oid[80];
            OBJ_obj2txt(oid, (int)sizeof(oid), X509_NAME_ENTRY_get_object(ent), 1);
            ASN1_STRING* val = X509_NAME_ENTRY_get_data(ent);
            std::string text((const char*)ASN1_STRING_get0_data(val), (size_t)ASN1_STRING_length(val));
            // TCG EK credential profile directoryName attributes:
            // 2.23.133.2.1 tcg-at-tpmManufacturer, .2.2 model, .2.3 version.
            if(std::string(oid) == "2.23.133.2.1")
            {
                haveMfr = true;
                mfrKnown = knownTpmManufacturer(text);
            }
            else if(std::string(oid) == "2.23.133.2.2")
                haveModel = true;
            else if(std::string(oid) == "2.23.133.2.3")
                haveVer = true;
        }
    }
    GENERAL_NAMES_free(names);
    if(!haveMfr || !haveModel || !haveVer || !mfrKnown)
    {
        std::cerr << "tpm certificate subject alt name was invalid" << std::endl;
        return false;
    }
    return true;
}

bool tpmCertRequirements(X509* cert)
{
    // OpenSSL reports the version 0-based, so 2 is X.509 v3 (required by the TCG EK profile).
    if(X509_get_version(cert) != 2)
    {
        std::cerr << "tpm certificate version was not 3" << std::endl;
        return false;
    }
    if(X509_NAME_entry_count(X509_get_subject_name(cert)) != 0)
    {
        std::cerr << "tpm certificate subject was not empty" << std::endl;
        return false;
    }
    if(!tpmSanOk(cert))
        return false;

    EXTENDED_KEY_USAGE* eku = (EXTENDED_KEY_USAGE*)X509_get_ext_d2i(cert, NID_ext_key_usage, nullptr, nullptr);
    if(!eku || sk_ASN1_OBJECT_num(eku) < 1)
    {
        std::cerr << "tpm certificate missing extended key usage" << std::endl;
        EXTENDED_KEY_USAGE_free(eku);
        return false;
    }
    char ekuOid[80];
    OBJ_obj2txt(ekuOid, (int)sizeof(ekuOid), sk_ASN1_OBJECT_value(eku, 0), 1);
    EXTENDED_KEY_USAGE_free(eku);
    // tcg-kp-AIKCertificate, the attestation identity key EKU from the TCG EK profile.
    if(std::string(ekuOid) != "2.23.133.8.3")
    {
        std::cerr << "tpm certificate EKU was not 2.23.133.8.3" << std::endl;
        return false;
    }

    BASIC_CONSTRAINTS* bc = (BASIC_CONSTRAINTS*)X509_get_ext_d2i(cert, NID_basic_constraints, nullptr, nullptr);
    if(!bc)
    {
        std::cerr << "tpm certificate missing basic constraints" << std::endl;
        return false;
    }
    bool ca = bc->ca != 0;
    BASIC_CONSTRAINTS_free(bc);
    if(ca)
    {
        std::cerr << "tpm certificate basic constraints CA was not false" << std::endl;
        return false;
    }
    return true;
}

bool verifyTpm(
    const AttStmtFields& attStmt,
    const std::vector<uint8_t>& authData,
    const std::string& clientDataJSONStr,
    const std::vector<uint8_t>& credentialPublicKey,
    const std::vector<std::string>& pemRoots,
    std::time_t certTime
)
{
    if(!attStmt.hasCertInfo || !attStmt.hasPubArea || !attStmt.hasAlg
        || !attStmt.hasX5c || !attStmt.hasSig)
    {
        std::cerr << "tpm attestation statement was incomplete" << std::endl;
        return false;
    }
    if(!attStmt.hasVer || attStmt.ver != "2.0")
    {
        std::cerr << "tpm attestation ver was not 2.0" << std::endl;
        return false;
    }

    const std::vector<uint8_t>& certInfo = attStmt.certInfo;
    const std::vector<uint8_t>& pubArea = attStmt.pubArea;
    const std::vector<uint8_t>& sig = attStmt.sig;
    const std::vector<std::vector<uint8_t>>& x5c = attStmt.x5c;
    if(x5c.empty())
        return false;
    if(!validateCertificateChain(x5c, pemRoots, certTime))
        return false;

    CosePublicKey cose;
    if(!readCosePublicKey(credentialPublicKey, cose))
        return false;
    int32_t kty = cose.kty;

    size_t off = 0;
    std::vector<uint8_t> tmp;
    if(!readSlice(pubArea, off, 2, tmp))
        return false;
    uint16_t pubType = readBe16(tmp, 0);
    if(!readSlice(pubArea, off, 2, tmp))
        return false;
    uint16_t nameAlg = readBe16(tmp, 0);
    if(!readSlice(pubArea, off, 4, tmp))
        return false;
    if(!readSlice(pubArea, off, 2, tmp))
        return false;
    uint16_t policyLen = readBe16(tmp, 0);
    if(!readSlice(pubArea, off, policyLen, tmp))
        return false;

    // TPM 2.0 Part 2: TPM_ALG_RSA = 0x0001, TPM_ALG_ECC = 0x0023.
    constexpr uint16_t kTpmAlgRsa = 0x0001;
    constexpr uint16_t kTpmAlgEcc = 0x0023;
    if(pubType == kTpmAlgRsa)
    {
        if(kty != (int32_t)PubKeyType::RSA)
        {
            std::cerr << "tpm pubArea indicated RSA but credential key was not" << std::endl;
            return false;
        }
        // TPMS_RSA_PARMS when symmetric and scheme are TPM_ALG_NULL:
        // alg (2) + scheme (2) + keyBits (2) + exponent (4).
        // Exponent 0 means the default 2^16+1 (TPM 2.0 Part 2).
        if(!readSlice(pubArea, off, 10, tmp))
            return false;
        uint32_t exponent = ((uint32_t)tmp[6] << 24) | ((uint32_t)tmp[7] << 16) | ((uint32_t)tmp[8] << 8) | tmp[9];
        if(exponent == 0)
            exponent = 65537;
        if(!readSlice(pubArea, off, 2, tmp))
            return false;
        uint16_t uniqueLen = readBe16(tmp, 0);
        std::vector<uint8_t> unique;
        if(!readSlice(pubArea, off, uniqueLen, unique))
            return false;
        const std::vector<uint8_t>& n = cose.n;
        const std::vector<uint8_t>& e = cose.e;
        if(unique != n)
        {
            std::cerr << "tpm pubArea modulus did not match credential public key" << std::endl;
            return false;
        }
        uint32_t keyExp = 0;
        for(uint8_t b : e)
            keyExp = (keyExp << 8) | b;
        if(keyExp != exponent)
        {
            std::cerr << "tpm pubArea exponent did not match credential public key" << std::endl;
            return false;
        }
    }
    else if(pubType == kTpmAlgEcc)
    {
        if(kty != (int32_t)PubKeyType::EC2)
        {
            std::cerr << "tpm pubArea indicated ECC but credential key was not" << std::endl;
            return false;
        }
        // TPMS_ECC_PARMS when symmetric, scheme, and kdf are TPM_ALG_NULL (8 bytes).
        // curveID is at offset 4. TPM_ECC_NIST_P256/P384/P521 = 0x0003/0x0004/0x0005.
        if(!readSlice(pubArea, off, 8, tmp))
            return false;
        uint16_t curve = readBe16(tmp, 4);
        int32_t expectCrv = 0;
        if(curve == 0x0003)
            expectCrv = (int32_t)PubKeyCrv::P256;
        else if(curve == 0x0004)
            expectCrv = (int32_t)PubKeyCrv::P384;
        else if(curve == 0x0005)
            expectCrv = (int32_t)PubKeyCrv::P521;
        else
        {
            std::cerr << "tpm pubArea curve is unsupported" << std::endl;
            return false;
        }
        int32_t keyCrv = cose.hasCrv ? cose.crv : 0;
        if(keyCrv != expectCrv)
        {
            std::cerr << "tpm pubArea curve did not match credential public key" << std::endl;
            return false;
        }
        if(!readSlice(pubArea, off, 2, tmp))
            return false;
        uint16_t xLen = readBe16(tmp, 0);
        std::vector<uint8_t> x;
        if(!readSlice(pubArea, off, xLen, x))
            return false;
        if(!readSlice(pubArea, off, 2, tmp))
            return false;
        uint16_t yLen = readBe16(tmp, 0);
        std::vector<uint8_t> y;
        if(!readSlice(pubArea, off, yLen, y))
            return false;
        if(x != cose.x || y != cose.y)
        {
            std::cerr << "tpm pubArea point did not match credential public key" << std::endl;
            return false;
        }
    }
    else
    {
        std::cerr << "tpm pubArea type is unsupported" << std::endl;
        return false;
    }

    off = 0;
    if(!readSlice(certInfo, off, 4, tmp))
        return false;
    // TPM_GENERATED_VALUE, the ASCII bytes 0xFF 'T' 'C' 'G'.
    uint32_t magic = ((uint32_t)tmp[0] << 24) | ((uint32_t)tmp[1] << 16) | ((uint32_t)tmp[2] << 8) | tmp[3];
    if(magic != 0xFF544347)
    {
        std::cerr << "tpm certInfo magic was not TPM_GENERATED_VALUE" << std::endl;
        return false;
    }
    if(!readSlice(certInfo, off, 2, tmp))
        return false;
    // TPM_ST_ATTEST_CERTIFY (TPM 2.0 Part 2, TPM_ST constants).
    uint16_t certType = readBe16(tmp, 0);
    if(certType != 0x8017)
    {
        std::cerr << "tpm certInfo type was not TPM_ST_ATTEST_CERTIFY" << std::endl;
        return false;
    }
    if(!readSlice(certInfo, off, 2, tmp))
        return false;
    if(!readSlice(certInfo, off, readBe16(tmp, 0), tmp))
        return false;
    if(!readSlice(certInfo, off, 2, tmp))
        return false;
    std::vector<uint8_t> extra;
    if(!readSlice(certInfo, off, readBe16(tmp, 0), extra))
        return false;
    // TPMS_CLOCK_INFO is 17 bytes (clock 8 + resetCount 4 + restartCount 4 + safe 1),
    // then firmwareVersion is a UINT64.
    if(!readSlice(certInfo, off, 17, tmp) || !readSlice(certInfo, off, 8, tmp))
        return false;
    if(!readSlice(certInfo, off, 2, tmp))
        return false;
    std::vector<uint8_t> attestedName;
    if(!readSlice(certInfo, off, readBe16(tmp, 0), attestedName) || attestedName.size() < 2)
        return false;

    const EVP_MD* nameMd = tpmHash(nameAlg);
    const EVP_MD* attestedMd = tpmHash(readBe16(attestedName, 0));
    if(!nameMd || !attestedMd)
    {
        std::cerr << "tpm hash algorithm is unsupported" << std::endl;
        return false;
    }

    auto clientHash = sha256(clientDataJSONStr);
    std::vector<uint8_t> attToBeSigned = authData;
    attToBeSigned.insert(attToBeSigned.end(), clientHash.begin(), clientHash.end());
    // extraData is hashed with the attestation statement alg's digest.
    PubKeyAlg attAlg = (PubKeyAlg)attStmt.alg;
    const EVP_MD* attMd = digestForAlg(attAlg);
    if(!attMd)
    {
        std::cerr << "tpm attestation alg is unsupported: " << attStmt.alg << std::endl;
        return false;
    }
    auto expectExtra = hashWith(attMd, attToBeSigned.data(), attToBeSigned.size());
    if(extra != expectExtra)
    {
        std::cerr << "tpm certInfo extraData did not match auth data and client data" << std::endl;
        return false;
    }

    auto pubHash = hashWith(nameMd, pubArea.data(), pubArea.size());
    if(attestedName.size() != 2 + pubHash.size()
        || std::memcmp(attestedName.data() + 2, pubHash.data(), pubHash.size()) != 0)
    {
        std::cerr << "tpm certInfo attested name did not match pubArea hash" << std::endl;
        return false;
    }
    (void)attestedMd;

    ParsedX509 leaf;
    if(!parseDerCert(x5c[0], leaf))
        return false;
    if(!verifySignatureEvp(leaf.pkey, attAlg, sig.data(), sig.size(), certInfo.data(), certInfo.size()))
    {
        std::cerr << "could not verify tpm attestation signature" << std::endl;
        return false;
    }
    if(!tpmCertRequirements(leaf.cert))
        return false;
    return true;
}

struct Ber
{
    const uint8_t* p;
    const uint8_t* end;

    bool header(uint8_t& tag, const uint8_t*& body, size_t& len)
    {
        if(p >= end)
            return false;
        tag = *p++;
        if(p >= end)
            return false;
        // X.690: the high bit marks a long-form length; the low 7 bits are the length-of-length.
        // More length bytes than a size_t holds wrapped l, and p + l then overflowed.
        size_t l = *p++;
        if(l & 0x80)
        {
            size_t n = l & 0x7f;
            l = 0;
            if(n == 0 || n > sizeof(size_t) || n > (size_t)(end - p))
                return false;
            for(size_t i = 0; i < n; ++i)
                l = (l << 8) | *p++;
        }
        if(l > (size_t)(end - p))
            return false;
        body = p;
        len = l;
        p += l;
        return true;
    }
};

bool berInteger(const uint8_t* body, size_t len, int64_t& out)
{
    if(len == 0 || len > 8)
        return false;
    // Two's complement: the high bit of the first byte is the sign.
    int64_t v = (body[0] & 0x80) ? -1 : 0;
    for(size_t i = 0; i < len; ++i)
        v = (v << 8) | body[i];
    out = v;
    return true;
}

bool parseExplicitTag(const uint8_t*& p, const uint8_t* end, size_t& tagNum, const uint8_t*& body, size_t& bodyLen)
{
    if(p >= end)
        return false;
    uint8_t first = *p++;
    // X.690: a tag number of 0x1F means the number continues in the following bytes.
    if((first & 0x1F) != 0x1F)
        tagNum = first & 0x1F;
    else
    {
        tagNum = 0;
        while(p < end)
        {
            uint8_t b = *p++;
            // X.690 base-128: the high bit means another byte follows.
            tagNum = (tagNum << 7) | (b & 0x7F);
            if((b & 0x80) == 0)
                break;
        }
    }
    if(p >= end)
        return false;
    // X.690 long-form length, same as Ber::header.
    size_t l = *p++;
    if(l & 0x80)
    {
        size_t n = l & 0x7f;
        l = 0;
        if(n == 0 || n > sizeof(size_t) || n > (size_t)(end - p))
            return false;
        for(size_t i = 0; i < n; ++i)
            l = (l << 8) | *p++;
    }
    if(l > (size_t)(end - p))
        return false;
    body = p;
    bodyLen = l;
    p += l;
    return true;
}

bool androidKeyDescriptionOk(const uint8_t* ext, size_t extLen, const std::vector<uint8_t>& clientDataHash)
{
    // X509_EXTENSION_get_data returns the OCTET STRING payload, which is the
    // KeyDescription SEQUENCE. Some callers still pass the full OCTET STRING.
    const uint8_t* seqStart = ext;
    size_t seqLen = extLen;
    // 0x04 is the ASN.1 OCTET STRING tag (X.690).
    if(extLen > 0 && ext[0] == 0x04)
    {
        Ber outer{ext, ext + extLen};
        uint8_t tag = 0;
        const uint8_t* body = nullptr;
        size_t len = 0;
        if(!outer.header(tag, body, len) || tag != 0x04)
            return false;
        seqStart = body;
        seqLen = len;
    }
    Ber seq{seqStart, seqStart + seqLen};
    uint8_t tag = 0;
    const uint8_t* body = nullptr;
    size_t len = 0;
    // 0x30 is the ASN.1 SEQUENCE tag.
    if(!seq.header(tag, body, len) || tag != 0x30)
    {
        std::cerr << "android-key description was not a sequence" << std::endl;
        return false;
    }

    const uint8_t* p = body;
    const uint8_t* end = body + len;
    const uint8_t* challenge = nullptr;
    size_t challengeLen = 0;
    const uint8_t* software = nullptr;
    size_t softwareLen = 0;
    const uint8_t* tee = nullptr;
    size_t teeLen = 0;
    int field = 0;
    while(p < end && field < 8)
    {
        uint8_t ftag = 0;
        const uint8_t* fbody = nullptr;
        size_t flen = 0;
        Ber fieldBer{p, end};
        if(!fieldBer.header(ftag, fbody, flen))
            return false;
        p = fieldBer.p;
        // Android KeyDescription field order (keymaster ASN.1):
        // 4 attestationChallenge, 6 softwareEnforced, 7 teeEnforced.
        if(field == 4)
        {
            challenge = fbody;
            challengeLen = flen;
        }
        else if(field == 6)
        {
            software = fbody;
            softwareLen = flen;
        }
        else if(field == 7)
        {
            tee = fbody;
            teeLen = flen;
        }
        ++field;
    }
    if(field < 8 || !challenge || !software || !tee)
        return false;
    if(challengeLen != clientDataHash.size() || std::memcmp(challenge, clientDataHash.data(), challengeLen) != 0)
    {
        std::cerr << "android-key attestationChallenge did not match clientDataHash" << std::endl;
        return false;
    }

    auto listOk = [](const uint8_t* data, size_t dataLen, bool teeList) -> bool
    {
        const uint8_t* p = data;
        const uint8_t* end = data + dataLen;
        bool sawAll = false;
        bool originOk = !teeList;
        bool purposeOk = !teeList;
        while(p < end)
        {
            size_t tagNum = 0;
            const uint8_t* body = nullptr;
            size_t blen = 0;
            if(!parseExplicitTag(p, end, tagNum, body, blen))
                return false;
            // keymaster AuthorizationList tag 600 is allApplications (must be absent).
            if(tagNum == 600)
                sawAll = true;
            if(!teeList)
                continue;
            // Tag 702 is origin. KM_ORIGIN_GENERATED is 0. 0x02 is the ASN.1 INTEGER tag.
            if(tagNum == 702)
            {
                Ber inner{body, body + blen};
                uint8_t itag = 0;
                const uint8_t* ibody = nullptr;
                size_t ilen = 0;
                int64_t origin = 0;
                // 0x02 INTEGER. origin 0 is KM_ORIGIN_GENERATED.
                if(!inner.header(itag, ibody, ilen) || itag != 0x02 || !berInteger(ibody, ilen, origin) || origin != 0)
                {
                    std::cerr << "android-key teeEnforced.origin was not KM_ORIGIN_GENERATED" << std::endl;
                    return false;
                }
                originOk = true;
            }
            // Tag 1 is purpose. KM_PURPOSE_SIGN is 2. 0x31 SET, 0x30 SEQUENCE, 0x02 INTEGER.
            if(tagNum == 1)
            {
                Ber inner{body, body + blen};
                uint8_t itag = 0;
                const uint8_t* ibody = nullptr;
                size_t ilen = 0;
                if(!inner.header(itag, ibody, ilen))
                    return false;
                // SET OF INTEGER, or a single INTEGER.
                std::vector<int64_t> purposes;
                if(itag == 0x31 || itag == 0x30)
                {
                    Ber set{ibody, ibody + ilen};
                    while(set.p < set.end)
                    {
                        uint8_t stag = 0;
                        const uint8_t* sbody = nullptr;
                        size_t slen = 0;
                        int64_t v = 0;
                        if(!set.header(stag, sbody, slen) || stag != 0x02 || !berInteger(sbody, slen, v))
                            return false;
                        purposes.push_back(v);
                    }
                }
                else if(itag == 0x02)
                {
                    int64_t v = 0;
                    if(!berInteger(ibody, ilen, v))
                        return false;
                    purposes.push_back(v);
                }
                purposeOk = purposes.size() == 1 && purposes[0] == 2; // KM_PURPOSE_SIGN
                if(!purposeOk)
                {
                    std::cerr << "android-key teeEnforced.purpose was not KM_PURPOSE_SIGN" << std::endl;
                    return false;
                }
            }
        }
        if(sawAll)
        {
            std::cerr << "android-key allApplications was present" << std::endl;
            return false;
        }
        if(!originOk || !purposeOk)
        {
            std::cerr << "android-key authorization list was missing origin or purpose" << std::endl;
            return false;
        }
        return true;
    };

    return listOk(software, softwareLen, false) && listOk(tee, teeLen, true);
}

bool verifyAndroidKey(
    const AttStmtFields& attStmt,
    const std::vector<uint8_t>& authData,
    const std::string& clientDataJSONStr,
    const std::vector<uint8_t>& credentialPublicKey,
    const std::vector<std::string>& pemRoots,
    std::time_t certTime
)
{
    if(!attStmt.hasSig || !attStmt.hasAlg)
    {
        std::cerr << "android-key attestation missing sig or alg" << std::endl;
        return false;
    }
    const std::vector<std::vector<uint8_t>>& x5c = attStmt.x5c;
    if(x5c.size() < 2)
    {
        std::cerr << "android-key attestation missing x5c" << std::endl;
        return false;
    }
    if(pemRoots.empty() || !derIsKnownRoot(x5c.back(), pemRoots))
    {
        std::cerr << "android-key x5c root was not a configured root" << std::endl;
        return false;
    }

    std::vector<std::vector<uint8_t>> chain(x5c.begin(), x5c.end() - 1);
    std::string rootPem;
    {
        BIO* bio = BIO_new(BIO_s_mem());
        const unsigned char* p = x5c.back().data();
        X509* root = d2i_X509(nullptr, &p, (long)x5c.back().size());
        if(!root || PEM_write_bio_X509(bio, root) != 1)
        {
            X509_free(root);
            BIO_free(bio);
            return false;
        }
        X509_free(root);
        char* data = nullptr;
        long len = BIO_get_mem_data(bio, &data);
        rootPem.assign(data, data + len);
        BIO_free(bio);
    }
    if(!validateCertificateChain(chain, std::vector<std::string>{rootPem}, certTime))
        return false;

    auto clientHash = sha256(clientDataJSONStr);
    std::vector<uint8_t> verificationData = authData;
    verificationData.insert(verificationData.end(), clientHash.begin(), clientHash.end());

    ParsedX509 leaf;
    if(!parseDerCert(x5c[0], leaf))
        return false;
    const std::vector<uint8_t>& sig = attStmt.sig;
    PubKeyAlg alg = (PubKeyAlg)attStmt.alg;
    if(!verifySignatureEvp(leaf.pkey, alg, sig.data(), sig.size(), verificationData.data(), verificationData.size()))
    {
        std::cerr << "could not verify android-key attestation signature" << std::endl;
        return false;
    }

    DecodedPublicKey* decoded = nullptr;
    if(!decodeCredentialPublicKey(credentialPublicKey, &decoded) || !decoded)
        return false;
    EVP_PKEY* credKey = nullptr;
    if(decoded->kty == PubKeyType::EC2)
        credKey = reinterpret_cast<DecodedPublicKeyEC2*>(decoded)->crypto.pkey;
    else if(decoded->kty == PubKeyType::RSA)
        credKey = reinterpret_cast<DecodedPublicKeyRSA*>(decoded)->crypto.pkey;
    bool match = spkiEqual(leaf.pkey, credKey);
    destroyPubKey(decoded);
    if(!match)
    {
        std::cerr << "android-key certificate public key did not match credential public key" << std::endl;
        return false;
    }

    // Android key attestation extension (keymaster KeyDescription).
    ASN1_OBJECT* oid = OBJ_txt2obj("1.3.6.1.4.1.11129.2.1.17", 1);
    int extIndex = X509_get_ext_by_OBJ(leaf.cert, oid, -1);
    ASN1_OBJECT_free(oid);
    if(extIndex < 0)
    {
        std::cerr << "android-key certificate missing key description" << std::endl;
        return false;
    }
    ASN1_OCTET_STRING* extData = X509_EXTENSION_get_data(X509_get_ext(leaf.cert, extIndex));
    std::vector<uint8_t> hash(clientHash.begin(), clientHash.end());
    if(!androidKeyDescriptionOk(ASN1_STRING_get0_data(extData), (size_t)ASN1_STRING_length(extData), hash))
        return false;
    return true;
}

std::string standardBase64(const uint8_t* data, size_t len)
{
    std::string out(((len + 2) / 3) * 4, '\0');
    int n = EVP_EncodeBlock((unsigned char*)out.data(), data, (int)len);
    if(n < 0)
        return {};
    out.resize((size_t)n);
    return out;
}

bool verifyAndroidSafetyNet(
    const AttStmtFields& attStmt,
    const std::vector<uint8_t>& authData,
    const std::string& clientDataJSONStr,
    const std::vector<std::string>& pemRoots,
    std::time_t certTime,
    bool verifyTimestamp
)
{
    if(!attStmt.hasVer || !attStmt.hasResponse)
    {
        std::cerr << "safetynet attestation missing ver or response" << std::endl;
        return false;
    }
    if(pemRoots.empty())
    {
        std::cerr << "safetynet attestation requires a configured root" << std::endl;
        return false;
    }

    std::string jws(attStmt.response.begin(), attStmt.response.end());
    size_t dot1 = jws.find('.');
    size_t dot2 = dot1 == std::string::npos ? std::string::npos : jws.find('.', dot1 + 1);
    if(dot1 == std::string::npos || dot2 == std::string::npos || jws.find('.', dot2 + 1) != std::string::npos)
    {
        std::cerr << "safetynet JWS did not have three parts" << std::endl;
        return false;
    }
    std::string headerPart = jws.substr(0, dot1);
    std::string payloadPart = jws.substr(dot1 + 1, dot2 - dot1 - 1);
    std::string sigPart = jws.substr(dot2 + 1);

    json header = json::parse(decodeBase64Url(headerPart), nullptr, false);
    json payload = json::parse(decodeBase64Url(payloadPart), nullptr, false);
    if(header.is_discarded() || payload.is_discarded())
    {
        std::cerr << "safetynet JWS JSON was malformed" << std::endl;
        return false;
    }

    auto clientHash = sha256(clientDataJSONStr);
    std::vector<uint8_t> nonceInput = authData;
    nonceInput.insert(nonceInput.end(), clientHash.begin(), clientHash.end());
    // SafetyNet nonce is standard base64 (not base64url) of SHA-256(authData || clientDataHash).
    auto nonceHash = sha256Bytes(nonceInput);
    std::string nonce = standardBase64(nonceHash.data(), nonceHash.size());
    if(payload.value("nonce", std::string()) != nonce)
    {
        std::cerr << "safetynet payload nonce was not the expected value" << std::endl;
        return false;
    }
    if(!payload.value("basicIntegrity", false))
    {
        std::cerr << "safetynet could not verify device integrity" << std::endl;
        return false;
    }
    if(verifyTimestamp)
    {
        int64_t timestampMs = payload.value("timestampMs", (int64_t)0);
        int64_t nowMs = (int64_t)std::time(nullptr) * 1000;
        // py_webauthn verify_safetynet_timestamp allows ten seconds of skew.
        constexpr int64_t kGraceMs = 10 * 1000;
        if(timestampMs > nowMs + kGraceMs || timestampMs < nowMs - kGraceMs)
        {
            std::cerr << "safetynet payload timestamp was outside the grace window" << std::endl;
            return false;
        }
    }

    if(!header.contains("x5c") || !header["x5c"].is_array() || header["x5c"].empty())
        return false;
    std::vector<std::vector<uint8_t>> x5c;
    for(const auto& entry : header["x5c"])
    {
        if(!entry.is_string())
            return false;
        std::string der = decodeBase64Url(entry.get<std::string>());
        x5c.emplace_back(der.begin(), der.end());
    }
    if(!validateCertificateChain(x5c, pemRoots, certTime))
        return false;

    ParsedX509 leaf;
    if(!parseDerCert(x5c[0], leaf))
        return false;
    char cn[256];
    int cnLen = X509_NAME_get_text_by_NID(X509_get_subject_name(leaf.cert), NID_commonName, cn, (int)sizeof(cn));
    // SafetyNet attestation certificates are issued to this hostname.
    if(cnLen < 0 || std::string(cn, (size_t)cnLen) != "attest.android.com")
    {
        std::cerr << "safetynet certificate common name was not attest.android.com" << std::endl;
        return false;
    }
    // SafetyNet JWS is RSA PKCS1 SHA-256.
    if(header.value("alg", std::string()) != "RS256")
    {
        std::cerr << "safetynet JWS alg was not RS256" << std::endl;
        return false;
    }
    std::string signedPart = headerPart + "." + payloadPart;
    std::string signature = decodeBase64Url(sigPart);
    std::vector<uint8_t> signedData(signedPart.begin(), signedPart.end());
    if(!verifySignatureEvp(
            leaf.pkey,
            PubKeyAlg::RSASSA_PKCS1_v1_5_SHA_256,
            (const uint8_t*)signature.data(),
            signature.size(),
            signedData.data(),
            signedData.size()))
    {
        std::cerr << "could not verify safetynet attestation signature" << std::endl;
        return false;
    }
    return true;
}

bool verifyAttestationObject(
    const AttestationObject& attestationObject,
    const std::vector<uint8_t>& authData,
    const std::string& clientDataJSONStr,
    const AttestationRoots& roots,
    std::time_t certTime,
    bool verifySafetynetTimestamp
)
{
    const std::vector<uint8_t>& credKey = attestationObject.authenticatorData.attestedCredData.credentialPublicKey;
    const std::string& fmt = attestationObject.fmt;

    if(fmt == "none")
    {
        if(!attestationObject.attStmt.isEmpty)
        {
            std::cerr << "attestation object with fmt none should not have a statement" << std::endl;
            return false;
        }
        return true;
    }
    if(fmt == "fido-u2f")
    {
        return verifyFidoU2f(
            attestationObject.attStmt,
            attestationObject.authenticatorData.rpIdHash,
            attestationObject.authenticatorData.attestedCredData.aaguid,
            attestationObject.authenticatorData.attestedCredData.credentialId,
            credKey,
            clientDataJSONStr,
            roots.fidoU2f,
            certTime
        );
    }
    if(fmt == "packed")
    {
        return verifyPacked(attestationObject.attStmt, authData, clientDataJSONStr, credKey, roots.packed, certTime);
    }
    if(fmt == "tpm")
    {
        return verifyTpm(attestationObject.attStmt, authData, clientDataJSONStr, credKey, roots.tpm, certTime);
    }
    if(fmt == "apple")
    {
        return verifyApple(attestationObject.attStmt, authData, clientDataJSONStr, credKey, roots.apple, certTime);
    }
    if(fmt == "android-safetynet")
    {
        return verifyAndroidSafetyNet(
            attestationObject.attStmt,
            authData,
            clientDataJSONStr,
            roots.androidSafetynet,
            certTime,
            verifySafetynetTimestamp
        );
    }
    if(fmt == "android-key")
    {
        return verifyAndroidKey(attestationObject.attStmt, authData, clientDataJSONStr, credKey, roots.androidKey, certTime);
    }

    std::cerr << "Unknown attestation object fmt: " << fmt << std::endl;
    return false;
}

} //namespace internal

// Credential ids are base64url text in WebAuthn JSON, same as challenge and user.id.
inline std::string credentialIdBase64Url(const std::vector<uint8_t>& id)
{
    if(id.empty())
        return {};
    return encodeBase64Url((const char*)id.data(), id.size());
}

bool generateSignupChallenge(
    json& j, //output 
    const std::string& rpId,
    const std::string& rpName,
    const std::string& userName,
    const std::string& userId = "",
    const std::string& userDisplayName = "",
    const std::string& challenge = "",
    int timeout = 60000,
    const std::string& attestation = "none", //none, indirect, direct, enterprise
    const AuthenticatorSelectionCriteria* selectionCriteria = nullptr,
    const std::vector<PublicKeyCredentialDescriptor>& excludeCredentials = {},
    const std::vector<PubKeyAlg>& supportedPubKeyAlgos = defaultSupportedPubKeyAlgos,
    const std::vector<std::string>& hints = {}
)
{
    using namespace internal;

    if(rpId.empty())
    {
        std::cerr << "rpId cannot be empty" << std::endl;
        return false;
    }

    if(rpName.empty())
    {
        std::cerr << "rpName cannot be empty" << std::endl;
        return false;
    }

    if(userName.empty())
    {
        std::cerr << "userName cannot be empty" << std::endl;
        return false;
    }

    std::string userIdStr;
    if(userId.empty())
    {
        std::vector<uint8_t> bytes = generateRandomBytes(64);
        userIdStr = encodeBase64Url((const char*)&bytes[0], bytes.size());
    }
    else
    {
        userIdStr = userId;
    }

    std::string userDisplayNameStr = userDisplayName.empty() ? userName : userDisplayName;

    std::string challengeStr;
    if(challenge.empty())
    {
        std::vector<uint8_t> bytes = generateRandomBytes(64);
        challengeStr = encodeBase64Url((const char*)&bytes[0], bytes.size());
    }
    else
    {
        challengeStr = challenge;
    }

    json response;

    response["createCredentialArgs"] = {};

    response["createCredentialArgs"]["publicKey"]["rp"] = {
        {"id", rpId},
        {"name", rpName}
    };

    response["createCredentialArgs"]["publicKey"]["user"] = {
        {"id", userIdStr},
        {"name", userName},
        {"displayName", userDisplayNameStr}
    };

    response["createCredentialArgs"]["publicKey"]["challenge"] = challengeStr;

    for(size_t c = 0; c < supportedPubKeyAlgos.size(); ++c)
    {
        response["createCredentialArgs"]["publicKey"]["pubKeyCredParams"][c]["alg"] = supportedPubKeyAlgos[c]; 
        response["createCredentialArgs"]["publicKey"]["pubKeyCredParams"][c]["type"] = "public-key";
    }

    response["createCredentialArgs"]["publicKey"]["timeout"] = timeout;
    response["createCredentialArgs"]["publicKey"]["attestation"] = attestation;

    for(size_t c = 0; c < excludeCredentials.size(); ++c)
    {
        response["createCredentialArgs"]["publicKey"]["excludeCredentials"][c]["id"] =
            credentialIdBase64Url(excludeCredentials[c].id);
        response["createCredentialArgs"]["publicKey"]["excludeCredentials"][c]["type"] = excludeCredentials[c].type;
        for(size_t d = 0; d < excludeCredentials[c].transports.size(); ++d)
        {
            response["createCredentialArgs"]["publicKey"]["excludeCredentials"][c]["transports"][d] = excludeCredentials[c].transports[d];
        }
    }

    response["createCredentialArgs"]["publicKey"]["hints"] = hints;

    if(selectionCriteria)
    {   
        response["createCredentialArgs"]["publicKey"]["authenticatorSelection"]["authenticatorAttachment"] = selectionCriteria->attachment;
        response["createCredentialArgs"]["publicKey"]["authenticatorSelection"]["residentKey"] = selectionCriteria->residentKey;
        response["createCredentialArgs"]["publicKey"]["authenticatorSelection"]["requireResidentKey"] = 
            selectionCriteria->residentKey == "required" ? true : selectionCriteria->requireResidentKey;
        response["createCredentialArgs"]["publicKey"]["authenticatorSelection"]["userVerification"] = selectionCriteria->userVerification;
    }

    j = response;

    return true;
}

bool verifySignupResponse(
        const json& j, //input credential object
        VerifiedRegistration& v, //output object
        const std::string& expectedChallenge,
        const std::string& expectedRpId,
        const std::string& expectedOrigin,
        bool requireUserPresence = true,
        bool requireUserVerification = false,
        const std::vector<PubKeyAlg>& supportedPubKeyAlgos = defaultSupportedPubKeyAlgos,
        const AttestationRoots& roots = AttestationRoots(),
        std::time_t certVerificationTime = 0,
        bool verifySafetynetTimestamp = true
    )
{
    using namespace internal;

    std::string rawIdBase64Str = j["rawId"];
    std::string credID = j["id"];

    if(credID != rawIdBase64Str)
    {
        std::cerr << "raw cred id: " << rawIdBase64Str << " and credID don't match " << credID << std::endl;
        return false;
    }

    std::string type = j["type"];

    if (type != "public-key")
    {
        std::cerr << "type: " << type << " isn't set properly" << std::endl;
        return false;
    }
    
    std::string clientDataJSONBase64Str = j["response"]["clientDataJSON"];
    std::string clientDataJSONStr = decodeBase64Url(clientDataJSONBase64Str);
    json clientData = json::parse(clientDataJSONStr, nullptr, false);
    if(clientData.is_discarded() || !clientData.is_object())
    {
        std::cerr << "clientDataJSON was malformed" << std::endl;
        return false;
    }

    if(debugPrint)
    {
        std::cout << clientData.dump(2) << std::endl;
    }

    if(clientData["type"] != "webauthn.create")
    {
        std::cerr << "clientdata type: " << clientData["type"] << " isn't set properly" << std::endl;
        return false;
    } 

    if(clientData["challenge"] != expectedChallenge)
    {
        std::cerr << "challenges don't match" << std::endl;
        std::cerr << "received: " << clientData["challenge"] << " != expected: " << expectedChallenge << std::endl;
        return false;
    }

    if(clientData["origin"] != expectedOrigin)
    {
        std::cerr << "origin: " << clientData["origin"] << " != expected: " << expectedOrigin << std::endl;
        return false;
    }

    if(!tokenBindingOk(clientData))
        return false;

    std::string attestationObjectBase64Str = j["response"]["attestationObject"];
    std::vector<uint8_t> attestationObjectBytes = decodeBase64UrlBytes(attestationObjectBase64Str);
    AttestationObject attestationObject;
    std::vector<uint8_t> authDataBytes;
    if(!readAttestationObject(attestationObjectBytes, attestationObject.fmt, authDataBytes, attestationObject.attStmt))
    {
        std::cerr << "attestationObject was malformed" << std::endl;
        return false;
    }

    attestationObject.authenticatorData = parseAuthenticatorData(authDataBytes);

    auto expectedRpIdSHA256 = sha256(expectedRpId);

    if(expectedRpIdSHA256 != attestationObject.authenticatorData.rpIdHash)
    {
        std::cerr << "auth data rpIdHash: ";
        for(auto b : attestationObject.authenticatorData.rpIdHash)
        {
            std::cerr << b;
        }
        std::cerr << " doesn't match expected rpId Sha256: ";
        for(auto b : expectedRpIdSHA256)
        {
            std::cerr << b;
        }
        std::cerr << std::endl;
        return false;
    }

    if(requireUserPresence && !attestationObject.authenticatorData.flags.up())
    {
        std::cerr << "user presence was required, but wasn't present during auth" << std::endl;
        return false;
    }

    if(requireUserVerification && !attestationObject.authenticatorData.flags.uv())
    {
        std::cerr << "user verification was required, but wasn't verified during auth" << std::endl;
        return false;
    }

    if(attestationObject.authenticatorData.attestedCredData.credentialId.empty())
    {
        std::cerr << "authenticator didn't provide a credential id" << std::endl;
        return false;
    }

    if(attestationObject.authenticatorData.attestedCredData.credentialPublicKey.empty())
    {
        std::cerr << "authenticator didn't provide a credential pub key" << std::endl;
        return false;
    }
    
    DecodedPublicKey* credentialPublicKey = nullptr;
    if(!decodeCredentialPublicKey(attestationObject.authenticatorData.attestedCredData.credentialPublicKey, &credentialPublicKey))
    {
        std::cerr << "failed to decode credential public key" << std::endl;
        return false;
    }

    if(!credentialPublicKey
        || std::find(supportedPubKeyAlgos.begin(), supportedPubKeyAlgos.end(), credentialPublicKey->alg) == supportedPubKeyAlgos.end())
    {
        std::cerr << "pub key alg not supported" << std::endl;
        if(credentialPublicKey)
            destroyPubKey(credentialPublicKey);
        return false;
    }

    bool verified = verifyAttestationObject(
        attestationObject,
        authDataBytes,
        clientDataJSONStr,
        roots,
        certVerificationTime,
        verifySafetynetTimestamp
    );

    if(!verified)
    {
        std::cerr << "attestation statement couldn't be verified" << std::endl;
        destroyPubKey(credentialPublicKey);
        return false;
    }

    bool isMultiDevice = attestationObject.authenticatorData.flags.be();
    bool isBackedUp = attestationObject.authenticatorData.flags.bs();

    if(!isMultiDevice && isBackedUp)
    {
        std::cerr << "Single device credential indicated that it was backed up, which should be impossible" << std::endl;
        destroyPubKey(credentialPublicKey);
        return false;
    }

    v = VerifiedRegistration {
        attestationObject.authenticatorData.attestedCredData.credentialId,
        attestationObject.authenticatorData.attestedCredData.credentialPublicKey,
        attestationObject.authenticatorData.signCount,
        aaguidToString(attestationObject.authenticatorData.attestedCredData.aaguid),
        attestationObject.fmt,
        type,
        attestationObject.authenticatorData.flags.uv(),
        attestationObjectBase64Str,
        isMultiDevice,
        isBackedUp
    };

    destroyPubKey(credentialPublicKey);

    return true;
}

bool generateLoginChallenge(
    json& j, //output
    const std::string& rpId,
    const std::string& challenge = "",
    uint32_t timeout = 60000,
    const std::vector<PublicKeyCredentialDescriptor>& allowCredentials = {},
    std::string userVerification = "preferred" //preferred, required, discouraged
)
{
    using namespace internal;

    if(rpId.empty())
    {
        std::cerr << "rpId cannot be empty" << std::endl;
        return false;
    }

    std::string challengeStr;
    if(challenge.empty())
    {
        std::vector<uint8_t> bytes = generateRandomBytes(64);
        challengeStr = encodeBase64Url((const char*)&bytes[0], bytes.size());
    }
    else
    {
        challengeStr = challenge;
    }

    json response;

    response["getCredentialArgs"] = {};
    
    response["getCredentialArgs"]["publicKey"]["rpId"] = rpId;
    response["getCredentialArgs"]["publicKey"]["challenge"] = challengeStr;
    response["getCredentialArgs"]["publicKey"]["timeout"] = timeout;
    response["getCredentialArgs"]["publicKey"]["userVerification"] = userVerification;
    
    for(size_t c = 0; c < allowCredentials.size(); ++c)
    {
        // Login clients read allowCredentials from getCredentialArgs.
        // The same list is also stored under createCredentialArgs so a reader
        // of that key still sees it. The signup create() path is unchanged.
        response["getCredentialArgs"]["publicKey"]["allowCredentials"][c]["id"] =
            credentialIdBase64Url(allowCredentials[c].id);
        response["getCredentialArgs"]["publicKey"]["allowCredentials"][c]["type"] = allowCredentials[c].type;
        response["createCredentialArgs"]["publicKey"]["allowCredentials"][c]["id"] =
            credentialIdBase64Url(allowCredentials[c].id);
        response["createCredentialArgs"]["publicKey"]["allowCredentials"][c]["type"] = allowCredentials[c].type;
        for(size_t d = 0; d < allowCredentials[c].transports.size(); ++d)
        {
            response["getCredentialArgs"]["publicKey"]["allowCredentials"][c]["transports"][d] = allowCredentials[c].transports[d];
            response["createCredentialArgs"]["publicKey"]["allowCredentials"][c]["transports"][d] = allowCredentials[c].transports[d];
        }
    }

    j = response;

    return true;
}

bool verifyLoginResponse(
    const json& j, //input
    VerifiedAuthentication& v, //output
    const std::string& expectedChallenge,
    const std::string& expectedRpId,
    const std::string& expectedOrigin,
    const std::vector<uint8_t>& credentialPublicKey,
    uint32_t credentialCurrentSignCount,
    bool requireUserVerification = false
)
{
    using namespace internal;

    std::string rawIdBase64Str = j["rawId"];
    std::string credID = j["id"];

    if(credID != rawIdBase64Str)
    {
        std::cerr << "raw cred id: " << rawIdBase64Str << " and credID don't match " << credID << std::endl;
        return false;
    }

    std::string type = j["type"];

    if (type != "public-key")
    {
        std::cerr << "type: " << type << " isn't set properly" << std::endl;
        return false;
    }

    std::string clientDataJSONBase64Str = j["response"]["clientDataJSON"];
    std::string clientDataJSONStr = decodeBase64Url(clientDataJSONBase64Str);
    json clientData = json::parse(clientDataJSONStr, nullptr, false);
    if(clientData.is_discarded() || !clientData.is_object())
    {
        std::cerr << "clientDataJSON was malformed" << std::endl;
        return false;
    }

    if(debugPrint)
    {
        std::cout << clientData.dump(2) << std::endl;
    }

    if(clientData["type"] != "webauthn.get")
    {
        std::cerr << "clientdata type: " << clientData["type"] << " isn't set properly" << std::endl;
        return false;
    } 

    if(clientData["challenge"] != expectedChallenge)
    {
        std::cerr << "challenges don't match" << std::endl;
        return false;
    }

    if(clientData["origin"] != expectedOrigin)
    {
        std::cerr << "origin: " << clientData["origin"] << " != expected: " << expectedOrigin << std::endl;
        return false;
    }

    if(!tokenBindingOk(clientData))
        return false;

    std::string authenticatorDataBase64Str = j["response"]["authenticatorData"];
    std::vector<uint8_t> authenticatorDataBytes = decodeBase64UrlBytes(authenticatorDataBase64Str);
    AuthenticatorData authenticatorData = parseAuthenticatorData(authenticatorDataBytes);

    auto expectedRpIdSHA256 = sha256(expectedRpId);

    if(expectedRpIdSHA256 != authenticatorData.rpIdHash)
    {
        std::cerr << "auth data rpIdHash: ";
        for(auto b : authenticatorData.rpIdHash)
        {
            std::cerr << b;
        }
        std::cerr << " doesn't match expected rpId Sha256: ";
        for(auto b : expectedRpIdSHA256)
        {
            std::cerr << b;
        }
        std::cerr << std::endl;
        return false;
    }

    if(!authenticatorData.flags.up())
    {
        std::cerr << "user wasn't present during auth" << std::endl;
        return false;
    }

    if(requireUserVerification && !authenticatorData.flags.uv())
    {
        std::cerr << "user verification was required, but wasn't verified during auth" << std::endl;
        return false;
    }

    if(
        (authenticatorData.signCount > 0 || credentialCurrentSignCount > 0) &&
        (authenticatorData.signCount <= credentialCurrentSignCount)
    )
    {
        std::cerr << "response sign count " << authenticatorData.signCount << " was not greater than current count of " << credentialCurrentSignCount << std::endl;
        return false;
    }

    auto clientDataHash = sha256(clientDataJSONStr);

    std::vector<uint8_t> signedData;
    signedData.insert(signedData.end(), authenticatorDataBytes.begin(), authenticatorDataBytes.end());
    signedData.insert(signedData.end(), clientDataHash.begin(), clientDataHash.end());

    std::string signatureBase64Str = j["response"]["signature"];
    std::vector<uint8_t> signature = decodeBase64UrlBytes(signatureBase64Str);

    if(debugPrint)
    {
        std::cout << "AuthenticatorData: " << bytesToString(authenticatorDataBytes) << std::endl;
        std::cout << "clientDataJSONStr: " << clientDataJSONStr << std::endl;
        std::cout << "clientDataHashStr: " << bytesToString(clientDataHash) << std::endl;
        std::cout << "signedData: " << bytesToString(signedData) << std::endl;
        std::cout << "Signature: " << bytesToString(signature) << std::endl;
    }

    // destroyPubKey on every return, including the signature and backup-state
    // failures below. The success path used to free the key; these returns did not.
    struct OwnedDecodedPublicKey
    {
        internal::DecodedPublicKey* key = nullptr;

        ~OwnedDecodedPublicKey()
        {
            if(key)
                internal::destroyPubKey(key);
        }

        OwnedDecodedPublicKey() = default;
        OwnedDecodedPublicKey(const OwnedDecodedPublicKey&) = delete;
        OwnedDecodedPublicKey& operator=(const OwnedDecodedPublicKey&) = delete;
    };

    OwnedDecodedPublicKey decodedCredentialPublicKey;
    if(!decodeCredentialPublicKey(credentialPublicKey, &decodedCredentialPublicKey.key))
    {
        std::cerr << "failed to decode credential public key" << std::endl;
        return false;
    }

    bool verified = verifySignature(
        decodedCredentialPublicKey.key,
        signature,
        signedData
    );

    if(!verified)
    {
        std::cerr << "could not verify authentication signature" << std::endl;
        return false;
    }

    bool isMultiDevice = authenticatorData.flags.be();
    bool isBackedUp = authenticatorData.flags.bs();

    if(!isMultiDevice && isBackedUp)
    {
        std::cerr << "Single device credential indicated that it was backed up, which should be impossible" << std::endl;
        return false;
    }

    std::vector<uint8_t> rawIdDecoded = decodeBase64UrlBytes(rawIdBase64Str);

    v = VerifiedAuthentication {
        std::move(rawIdDecoded),
        authenticatorData.signCount,
        isMultiDevice,
        isBackedUp,
        authenticatorData.flags.uv()
    };

    return true;
}

}