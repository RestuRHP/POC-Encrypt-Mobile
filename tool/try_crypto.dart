import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:encrypt/encrypt.dart';
import 'package:http/http.dart' as http;
import 'package:pointycastle/asymmetric/api.dart' show RSAPublicKey;

Future<void> post(Map<String, String> payload, String label) async {
  final res = await http.post(
    Uri.parse('http://localhost:8080/api/auth/login/encrypted'),
    headers: {'Content-Type': 'application/json'},
    body: jsonEncode(payload),
  );
  final body = res.body.length > 160 ? res.body.substring(0, 160) : res.body;
  print('${label.padRight(40)} -> ${res.statusCode}  $body');
}

Uint8List randBytes(int n) =>
    Uint8List.fromList(List.generate(n, (_) => Random.secure().nextInt(256)));

void main() async {
  final pem = await File('public_key.pem').readAsString();
  final pub = RSAKeyParser().parse(pem) as RSAPublicKey;

  const plaintexts = {
    'json_creds': '{"email":"restuhayatpradana@gmail.com","password":"Password123"}',
    'form': 'email=restuhayatpradana@gmail.com&password=Password123',
    'password_only': 'Password123',
  };

  final rsaVariants = {
    'oaep_sha256': RSA(
        publicKey: pub, encoding: RSAEncoding.OAEP, digest: RSADigest.SHA256),
    'oaep_sha1': RSA(
        publicKey: pub, encoding: RSAEncoding.OAEP, digest: RSADigest.SHA1),
    'pkcs1': RSA(publicKey: pub, encoding: RSAEncoding.PKCS1),
  };

  for (final pt in plaintexts.entries) {
    for (final rsa in rsaVariants.entries) {
      final sessionKey = randBytes(32);
      final nonce = randBytes(12);
      final aes = AES(Key(Uint8List.fromList(sessionKey)),
          mode: AESMode.gcm, padding: null);
      final enc = aes.encrypt(Uint8List.fromList(utf8.encode(pt.value)),
          iv: IV(Uint8List.fromList(nonce)));
      final encKey = rsa.value.encrypt(sessionKey).bytes;
      await post({
        'encrypted_key': base64Encode(encKey),
        'nonce': base64Encode(nonce),
        'ciphertext': base64Encode(enc.bytes),
      }, '${pt.key} / ${rsa.key}');
    }
  }
}
