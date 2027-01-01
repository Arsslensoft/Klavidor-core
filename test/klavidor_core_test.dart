@TestOn('vm')
library;

// The entry library names the package and holds nothing to call: importing it is the test.
// ignore: unused_import
import 'package:klavidor_core/klavidor_core.dart';
import 'package:test/test.dart';

void main() {
  test('the library loads', () {
    expect(true, isTrue);
  });
}
