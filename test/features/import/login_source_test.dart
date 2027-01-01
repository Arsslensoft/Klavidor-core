@TestOn('vm')
library;

import 'dart:convert';

import 'package:klavidor_core/features/import/formats/csv_logins.dart';
import 'package:klavidor_core/models/login.dart';
import 'package:test/test.dart';

void main() {
  test('a login read from CSV says so in source, which the reports count as imported', () {
    var next = 0;
    final result = readLoginCsv(
      'name,url,username,password\nGitHub,https://github.com/login,me,hunter2\n',
      newId: () => 'id-${next++}',
      now: 100,
    );
    final login = result.logins.single;
    expect(login.source, 'csv');
    expect(login.source, Login.fromCsv);
    expect(jsonEncode(login.toJson()), contains('"source":"csv"'));
  });

  test('the source of an older CSV import, which has none, still reads as made in Klavidor', () {
    final login = Login.fromJson(jsonDecode('{"id":"l1","name":"GitHub","addedAt":1}') as Map<String, Object?>);
    expect(login.source, isNull);
  });
}
