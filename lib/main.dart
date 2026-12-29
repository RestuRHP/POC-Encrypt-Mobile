import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';
import 'package:encrypt/encrypt.dart' show RSA, RSAEncoding, RSADigest, RSAKeyParser;
import 'package:http/http.dart' as http;
import 'package:pointycastle/asymmetric/api.dart' show RSAPublicKey;

/// Encrypted payload sent to the backend.
/// Format: {"encrypted_key", "nonce", "ciphertext"} (base64).
class EncryptedPayload {
  final String encryptedKey;
  final String nonce;
  final String ciphertext;

  const EncryptedPayload({
    required this.encryptedKey,
    required this.nonce,
    required this.ciphertext,
  });

  Map<String, String> toJson() => {
    'encrypted_key': encryptedKey,
    'nonce': nonce,
    'ciphertext': ciphertext,
  };
}

/// Encrypts sensitive payloads before sending them to the backend.
///
/// Flow:
/// 1. Generate a random AES-256 session key (single-use).
/// 2. Encrypt plaintext with AES-256-GCM (random 12-byte nonce).
///    Output = ciphertext || 16-byte GCM auth tag (same as Python AESGCM).
/// 3. Encrypt the session key with RSA-OAEP (SHA-256 / MGF1-SHA256).
/// 4. Return {encrypted_key, nonce, ciphertext} as base64.
class SecurePayloadEncryptor {
  static const int _sessionKeyLength = 32; // AES-256
  static const int _nonceLength = 12; // GCM standard nonce size

  final RSA _rsa;
  final Random _random;
  final AesGcm _aesGcm = AesGcm.with256bits();

  /// [publicKeyPem] is the backend RSA public key (PEM format).
  SecurePayloadEncryptor(String publicKeyPem, {Random? random})
      : _rsa = RSA(
    publicKey: RSAKeyParser().parse(publicKeyPem) as RSAPublicKey,
    encoding: RSAEncoding.OAEP,
    digest: RSADigest.SHA256,
  ),
        _random = random ?? Random.secure();

  Future<EncryptedPayload> encrypt(String plaintext) async {
    final sessionKey = _randomBytes(_sessionKeyLength);
    final nonce = _randomBytes(_nonceLength);

    // AES-256-GCM via cryptography package — proper auth tag support
    final secretKey = SecretKey(sessionKey);
    final secretBox = await _aesGcm.encrypt(
      utf8.encode(plaintext),
      secretKey: secretKey,
      nonce: nonce,
    );

    // secretBox.cipherText = encrypted data only
    // secretBox.mac.bytes = 16-byte GCM auth tag
    // Backend expects: ciphertext || tag (AES/GCM/NoPadding format)
    final combined = Uint8List.fromList([
      ...secretBox.cipherText,
      ...secretBox.mac.bytes,
    ]);

    // RSA-OAEP SHA-256
    final encryptedSessionKey = _rsa.encrypt(sessionKey).bytes;

    return EncryptedPayload(
      encryptedKey: base64Encode(encryptedSessionKey),
      nonce: base64Encode(nonce),
      ciphertext: base64Encode(combined),
    );
  }

  Uint8List _randomBytes(int length) {
    return Uint8List.fromList(
      List<int>.generate(length, (_) => _random.nextInt(256)),
    );
  }
}

/// Fetches the backend public key from GET /api/keys/public.
/// Falls back to the local public_key.pem file if the server is unreachable.
Future<String> fetchPublicKey() async {
  try {
    final response = await http.get(Uri.parse('http://localhost:8080/api/keys/public'));
    if (response.statusCode == 200) {
      final json = jsonDecode(response.body) as Map<String, dynamic>;
      final key = json['public_key'] as String?;
      if (key != null && key.isNotEmpty) return key;
    }
    stderr.writeln('WARN: /api/keys/public returned ${response.statusCode}, using local file.');
  } catch (e) {
    stderr.writeln('WARN: cannot reach backend ($e), using local public_key.pem.');
  }
  return File('public_key.pem').readAsString();
}

Future<void> main() async {
  final publicKeyPem = await fetchPublicKey();
  print('PublicKey : $publicKeyPem');
  final encryptor = SecurePayloadEncryptor(publicKeyPem);

  const plaintext = '{"email":"testing@test.id","password":"password123"}';
  final payload = await encryptor.encrypt(plaintext);

  print('Plaintext : $plaintext');
  print('Payload   : ${jsonEncode(payload.toJson())}');

  final body = jsonEncode(payload.toJson());
  print('Curl     : curl -X POST http://localhost:8080/api/auth/login/encrypted \\');
  print('           -H "Content-Type: application/json" \\');
  print('           -d \'$body\'');

  final response = await http.post(
    Uri.parse('http://localhost:8080/api/auth/login/encrypted'),
    headers: {'Content-Type': 'application/json'},
    body: body,
  );

  print('Status    : ${response.statusCode}');
  print('Response  : ${response.body}');
}