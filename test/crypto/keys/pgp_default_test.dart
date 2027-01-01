@TestOn('vm')
library;

import 'package:klavidor_core/crypto/keys/keys.dart';
import 'package:test/test.dart';

void main() {
  test('the default is post-quantum', () async {
    const request = PgpKeyRequest(name: 'Ada Lovelace', email: 'ada@example.org');
    expect(request.type, PgpKeyType.pqCat5);

    final key = (await makeKey(request)).pgp!;
    expect(key.primary.algorithm, 'mld87');
    expect(key.subkeys.single.algorithm, 'mlk1024');
  });
}
