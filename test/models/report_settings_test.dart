@TestOn('vm')
library;

import 'dart:convert';

import 'package:klavidor_core/models/report_settings.dart';
import 'package:test/test.dart';

ReportSettings _read(String text) => ReportSettings.fromJson(jsonDecode(text) as Map<String, Object?>);

void main() {
  group('settingsItemId', () {
    // Worked by hand with:
    //   python3 -c "import hashlib;h=bytearray(hashlib.sha256(b'kemlock-settings-v1|USER').digest()[:16]);
    //               h[6]=(h[6]&0x0f)|0x80;h[8]=(h[8]&0x3f)|0x80;print(h.hex())"
    test('is the same UUID for the same account on every device', () {
      expect(settingsItemId('user-1'), 'cd1ee2c7-41b2-8613-b2fa-ed803fbfa2a0');
      expect(settingsItemId('11111111-2222-3333-4444-555555555555'), '0df3640b-2588-89a2-a060-fcc5875c4500');
    });

    test('of a vault with no account is the id of "local:" and the vault id', () {
      expect(localSettingsItemId('vault-1'), '682ac2f4-e63b-860d-bf0a-9bc5d6c0c761');
      expect(localSettingsItemId('vault-1'), settingsItemId('local:vault-1'));
    });

    test('sets the version nibble to 8 and the variant to RFC 4122', () {
      for (final user in ['a', 'b', 'c', 'd', 'e', 'f']) {
        expect(settingsItemId(user), matches(RegExp(r'^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$')));
      }
    });
  });

  group('the item', () {
    test('has the defaults until a setting is changed', () {
      final settings = ReportSettings.defaults('s1');
      expect(settings.leakCheck.value, isFalse);
      expect(settings.listRefresh.value, isFalse);
      expect(settings.oldPasswordDays.value, 365);
      expect(settings.changedAt, 0);
      expect(
        jsonEncode(settings.toJson()),
        '{"id":"s1","leakCheck":{"value":false,"changedAt":0},"listRefresh":{"value":false,"changedAt":0},'
        '"oldPasswordDays":{"value":365,"changedAt":0}}',
      );
    });

    test('reads the body of section 7 and writes it back, with the keys it does not know', () {
      const body =
          '{"id":"s1","leakCheck":{"value":true,"changedAt":50,"by":"web"},"listRefresh":{"value":false,"changedAt":0},'
          '"oldPasswordDays":{"value":90,"changedAt":60},"later":{"x":1}}';
      final settings = _read(body);
      expect(settings.leakCheck.value, isTrue);
      expect(settings.oldPasswordDays.value, 90);
      expect(settings.changedAt, 60);
      expect(jsonEncode(settings.toJson()), body);
    });

    test('reads a field that is missing or wrong as its default', () {
      final settings = _read('{"id":"s1","leakCheck":{"value":"yes","changedAt":9},"oldPasswordDays":{"value":-3,"changedAt":9}}');
      expect(settings.leakCheck.value, isFalse);
      expect(settings.leakCheck.changedAt, 0);
      expect(settings.listRefresh.value, isFalse);
      expect(settings.oldPasswordDays.value, 365);
    });

    test('stamps only the settings a change touches', () {
      final settings = ReportSettings.defaults('s1').copyWith(leakCheck: true, listRefresh: false, now: 100);
      expect(settings.leakCheck.changedAt, 100);
      expect(settings.listRefresh.changedAt, 0);
      expect(settings.oldPasswordDays.changedAt, 0);
      expect(settings.copyWith(leakCheck: true, now: 200).leakCheck.changedAt, 100);
      expect(settings.copyWith(oldPasswordDays: 0, now: 300).oldPasswordDays.changedAt, 300);
    });
  });

  group('merge', () {
    ReportSettings make({
      bool leak = false,
      int leakAt = 0,
      bool refresh = false,
      int refreshAt = 0,
      int days = 365,
      int daysAt = 0,
      Map<String, Object?> extra = const {},
    }) => ReportSettings(
      id: 's1',
      leakCheck: SettingValue(leak, leakAt),
      listRefresh: SettingValue(refresh, refreshAt),
      oldPasswordDays: SettingValue(days, daysAt),
      extra: extra,
    );

    test('takes each field from the copy that changed it later', () {
      final a = make(leak: true, leakAt: 10, days: 30, daysAt: 5);
      final b = make(leak: false, leakAt: 7, days: 90, daysAt: 9, refresh: true, refreshAt: 2);
      final merged = a.merge(b);
      expect(merged.leakCheck, const SettingValue(true, 10));
      expect(merged.oldPasswordDays, const SettingValue(90, 9));
      expect(merged.listRefresh, const SettingValue(true, 2));
      expect(b.merge(a), merged);
    });

    test('on a tie takes the value that sends less', () {
      final a = make(leak: true, leakAt: 10, refresh: false, refreshAt: 4, days: 30, daysAt: 6);
      final b = make(leak: false, leakAt: 10, refresh: true, refreshAt: 4, days: 90, daysAt: 6);
      final merged = a.merge(b);
      expect(merged.leakCheck.value, isFalse);
      expect(merged.listRefresh.value, isFalse);
      expect(merged.oldPasswordDays.value, 30);
      expect(b.merge(a), merged);
    });

    test('keeps the keys neither copy knows, the later copy winning where both hold one', () {
      final a = make(leak: true, leakAt: 10, extra: {'x': 1, 'y': 1});
      final b = make(leak: false, leakAt: 20, extra: {'y': 2, 'z': 3});
      final merged = a.merge(b);
      expect(merged.extra, {'x': 1, 'y': 2, 'z': 3});
      expect(b.merge(a).extra, merged.extra);
    });

    test('merges the spaces that have had a chain as one list, whichever copy wins the tie', () {
      final id = make().id;
      final here = ReportSettings.fromJson({
        'id': id,
        'chainedSpaces': ['a'],
      });
      final web = ReportSettings.fromJson({
        'id': id,
        'chainedSpaces': ['a', 'b'],
      });
      expect(here.merge(web).chainedSpaces, ['a', 'b']);
      expect(web.merge(here).chainedSpaces, ['a', 'b']);
      expect(here.merge(web).toJson()['chainedSpaces'], ['a', 'b']);
    });

    test('is idempotent', () {
      final a = make(leak: true, leakAt: 10, days: 30, daysAt: 5);
      expect(a.merge(a), a);
    });
  });

  group('the heads of the chains', () {
    final id = settingsItemId('u1');
    ReportSettings read(Map<String, Object?> json) => ReportSettings.fromJson({'id': id, ...json});

    test('are optional: an item that lists a chained space with no head stays as it was', () {
      final old = read({
        'chainedSpaces': ['a'],
      });

      expect(old.chainHeads, isEmpty);
      expect(old.toJson().containsKey('chainHeads'), isFalse);
    });

    test('are written beside the list, read back, and keep the keys another client wrote', () {
      final back = read({
        'chainHeads': {
          'a': {'epoch': 2, 'seq': 4, 'link': 'bbbb', 'later': 1},
          'b': {'epoch': 1, 'seq': -1, 'link': 'cccc'},
        },
      });

      expect(back.chainHeads.keys, ['a']);
      expect(back.toJson()['chainHeads'], {
        'a': {'epoch': 2, 'seq': 4, 'link': 'bbbb', 'later': 1},
      });
      final kept = back.withChainHead('c', const ChainHead(epoch: 1, seq: 0, link: 'dddd'));
      expect(kept.chainedSpaces, ['c']);
      expect(kept.chainHeads.keys, ['a', 'c']);
    });

    test('merge to the higher epoch, then the higher sequence number, for each space', () {
      ReportSettings holding(ChainHead head) => ReportSettings.defaults(id).withChainHead('a', head);
      for (final (lower, higher) in const [
        (ChainHead(epoch: 1, seq: 3, link: 'b'), ChainHead(epoch: 1, seq: 4, link: 'b')),
        (ChainHead(epoch: 1, seq: 9, link: 'b'), ChainHead(epoch: 2, seq: 4, link: 'b')),
        (ChainHead(epoch: 1, seq: 4, link: 'c'), ChainHead(epoch: 1, seq: 4, link: 'b')),
      ]) {
        expect(holding(lower).merge(holding(higher)).chainHeads['a'], higher);
        expect(holding(higher).merge(holding(lower)).chainHeads['a'], higher);
      }
    });
  });
}
