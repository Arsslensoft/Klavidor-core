// How a server answers a client, by what the client says it reads (`x-kemlock-answers`).
import 'dart:convert';

import 'package:http/http.dart' as http;

/// [response] to [request] as a server gives it: a refused proof is named only to a client that asks for
/// `proof-refused`, and is else the `400 invalid-request` that older apps know.
http.Response kmAnsweredAsAsked(http.Request request, http.Response response) {
  if (response.statusCode != 403 || !response.body.contains('urn:kemlock:problem:proof-refused')) return response;
  final asked = (request.headers['x-kemlock-answers'] ?? '').split(',').map((answer) => answer.trim());
  if (asked.contains('proof-refused')) return response;
  return http.Response(
    jsonEncode({'type': 'urn:kemlock:problem:invalid-request', 'title': 'invalid-request', 'status': 400}),
    400,
    headers: {...response.headers, 'content-type': 'application/problem+json'},
  );
}
