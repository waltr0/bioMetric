// NeuroLock companion — owner cryptography.
//
// This file is the cryptographic counterpart to the Python side:
//   * signCommand(...)   produces signatures M15 (CommandVerifier) verifies.
//   * decryptRecord(...) decrypts blobs M13 (OwnerKeyEncryptor) produced.
//
// The owner's RSA PRIVATE key lives ONLY here (in Keystore-backed secure
// storage). The matching PUBLIC key was handed to the device at pairing, where:
//   - M13 encrypts GhostTrace uploads TO it (device cannot decrypt its own data).
//   - M15 verifies command signatures AGAINST it (a thief cannot forge commands).
//
// === Wire formats (must match the Python modules exactly) ===
//
// Command signature (M15 CommandVerifier):
//   message   = canonical JSON of the command map: keys sorted, no whitespace
//               (== Python json.dumps(cmd, sort_keys=True, separators=(',',':')))
//   algorithm = RSASSA-PKCS1-v1_5 with SHA-256
//   signature = base64(sig)
//   NOTE: command fields are strings + INTEGER ts (epoch seconds) to guarantee
//         identical JSON across Dart and Python (floats are not safe to match).
//
// GhostTrace record (M13 OwnerKeyEncryptor.encrypt):
//   blob = [2-byte big-endian len(encKey)] [encKey] [nonce(12)] [ciphertext+tag(16)]
//   encKey     = RSA-OAEP(SHA-256, MGF1-SHA-256, no label) of a random 32-byte AES key
//   ciphertext = AES-256-GCM(nonce, plaintext, aad="GHOSTTRACE"), tag appended
//   plaintext  = UTF-8 JSON of the tracking/alert record

import 'dart:collection';
import 'dart:convert';
import 'dart:typed_data';

import 'package:basic_utils/basic_utils.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:pointycastle/export.dart';

class OwnerCrypto {
  static const _storage = FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
  );
  static const _privKeyKey = 'neurolock.owner.private_key.pem';
  static const _gcmAad = 'GHOSTTRACE'; // must match M13 _GT_AAD

  RSAPrivateKey? _privateKey;

  bool get hasKey => _privateKey != null;

  /// Load the owner's private key from secure storage. Returns false if the
  /// device has not been paired yet.
  Future<bool> load() async {
    final pem = await _storage.read(key: _privKeyKey);
    if (pem == null || pem.isEmpty) return false;
    _privateKey = CryptoUtils.rsaPrivateKeyFromPem(pem);
    return true;
  }

  /// Provision the owner private key at pairing time. The key is generated once
  /// (alongside the device's public key) and only ever stored here.
  Future<void> provision(String privateKeyPem) async {
    // validate before persisting
    _privateKey = CryptoUtils.rsaPrivateKeyFromPem(privateKeyPem);
    await _storage.write(key: _privKeyKey, value: privateKeyPem);
  }

  Future<void> wipeKey() async {
    _privateKey = null;
    await _storage.delete(key: _privKeyKey);
  }

  // ----------------------------------------------------------------------- //
  // Command signing                                                         //
  // ----------------------------------------------------------------------- //

  /// Canonical JSON identical to Python's
  /// json.dumps(map, sort_keys=True, separators=(',',':')).
  /// Dart's jsonEncode emits no whitespace; we sort keys to match.
  static String canonicalJson(Map<String, dynamic> map) {
    final sorted = SplayTreeMap<String, dynamic>.from(map);
    return jsonEncode(sorted);
  }

  /// Sign a command map with RSASSA-PKCS1-v1_5 + SHA-256. Returns base64.
  String signCommand(Map<String, dynamic> command) {
    final key = _privateKey;
    if (key == null) throw StateError('owner key not loaded');
    final data = Uint8List.fromList(utf8.encode(canonicalJson(command)));
    // '0609608648016503040201' is the DER OID prefix for SHA-256.
    final signer = RSASigner(SHA256Digest(), '0609608648016503040201')
      ..init(true, PrivateKeyParameter<RSAPrivateKey>(key));
    final sig = signer.generateSignature(data);
    return base64.encode(sig.bytes);
  }

  // ----------------------------------------------------------------------- //
  // GhostTrace record decryption                                            //
  // ----------------------------------------------------------------------- //

  /// Decrypt a base64-encoded GhostTrace/alert blob into its JSON record.
  Map<String, dynamic> decryptRecordB64(String b64Blob) =>
      decryptRecord(base64.decode(b64Blob));

  /// Decrypt a raw GhostTrace/alert blob into its JSON record.
  Map<String, dynamic> decryptRecord(Uint8List blob) {
    final key = _privateKey;
    if (key == null) throw StateError('owner key not loaded');

    // parse frame
    final keyLen = (blob[0] << 8) | blob[1];
    var off = 2;
    final encKey = blob.sublist(off, off + keyLen);
    off += keyLen;
    final nonce = blob.sublist(off, off + 12);
    off += 12;
    final ct = blob.sublist(off);

    // 1) RSA-OAEP(SHA-256) unwrap the AES key.
    //    IMPORTANT: the OAEP hash MUST be SHA-256 to match M13 (PointyCastle's
    //    bare OAEPEncoding defaults to SHA-1 — do not use the default).
    final oaep = OAEPEncoding.withSHA256(RSAEngine())
      ..init(false, PrivateKeyParameter<RSAPrivateKey>(key));
    final aesKey = oaep.process(Uint8List.fromList(encKey));

    // 2) AES-256-GCM decrypt with the matching AAD; tag is the last 16 bytes.
    final gcm = GCMBlockCipher(AESEngine())
      ..init(
        false,
        AEADParameters(
          KeyParameter(aesKey),
          128, // 128-bit tag
          Uint8List.fromList(nonce),
          Uint8List.fromList(utf8.encode(_gcmAad)),
        ),
      );
    final plain = gcm.process(Uint8List.fromList(ct));
    return jsonDecode(utf8.decode(plain)) as Map<String, dynamic>;
  }
}
