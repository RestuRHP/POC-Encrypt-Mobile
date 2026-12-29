import 'dart:convert';
import 'dart:io';

import 'package:encrypt/encrypt.dart';
import 'package:http/http.dart' as http;
import 'package:pointycastle/asymmetric/api.dart' show RSAPublicKey;

import '../lib/main.dart' show SecurePayloadEncryptor;

Future<void> main() async {
  final pem = await File('public_key.pem').readAsString();
  final enc = SecurePayloadEncryptor(pem);

  const creds = '{"email":"restuhayatpradana@gmail.com","password":"Password123"}';
  final p = enc.encrypt(creds);
  final inner = p.toJson();

  final variants = <String, Object>{
    'flat': inner,
    'wrapped_payload': {'payload': inner},
    'wrapped_data': {'data': inner},
    'wrapped_encrypted': {'encrypted': inner},
    'camelCase': {
      'encryptedKey': p.encryptedKey,
      'nonce': p.nonce,
      'ciphertext': p.ciphertext,
    },
  };

  for (final entry in variants.entries) {
    final res = await http.post(
      Uri.parse('http://localhost:8080/api/auth/login/encrypted'),
      headers: {'Content-Type': 'application/json'},
      body: jsonEncode(entry.value),
    );
    print('${entry.key.padRight(18)} -> ${res.statusCode}  ${res.body.length > 200 ? res.body.substring(0, 200) : res.body}');
  }
}
