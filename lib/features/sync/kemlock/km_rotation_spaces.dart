/// The spaces' part of a rotation (`docs/crypto.md` "Rotating the root key", "Spaces"): in each space the account appends
/// a `rekey` that puts its new bundle on the chain, signed by the old key and cosigned by the new one, and then a `seal`
/// of the keys it holds to that bundle. The keys are opened with the old private keys, so this runs while they are kept.
///
/// When the account's keys may have been copied, so may the space keys it could open: a space where it is an Owner or
/// an Admin then gets new keys, and the others are named for an Owner to do it.
///
/// Pure Dart, no Flutter.
library;

import '../../../crypto/account/bundle.dart';
import '../../../crypto/account/encoding.dart' show b64urlEncode;
import '../../../crypto/bytes.dart' show constantTimeEquals;
import '../../spaces/server_spaces.dart';
import '../../spaces/space_actions.dart';
import '../../spaces/space_chain.dart';
import '../../spaces/space_replace.dart';
import '../../spaces/space_state.dart';
import 'km_account.dart';
import 'km_api.dart';
import 'km_rotation_api.dart';
import 'km_rotation_types.dart';

/// The engine of one space for [account], as the host builds it for a sync (`KmSpaceSync`), over a connection to the home.
typedef KmRotationSpaceSync = KmSpaceSync Function(String spaceId, KmAccount account);

/// A member of a space as the server lists it.
typedef KmRotationMember = ({String user, String role, String state});

class KmRotationSpaces {
  const KmRotationSpaces(this.spaceSync, {this.members});

  final KmRotationSpaceSync spaceSync;

  /// The members the server lists for a space, read for a space with no signed history.
  final Future<List<KmRotationMember>> Function(String space)? members;

  /// What would stop a rotation of [account] in the [spaces] it is in. [reconfirm] gets the old spaces where another
  /// Owner or Admin has to confirm the account again afterwards, and [losing] those where it would hold a key it can't
  /// open until another replaces it.
  Future<List<KmRotationBlocker>> blockers(
    List<KmRotationSpace> spaces,
    KmAccount account, {
    List<String>? reconfirm,
    List<String>? losing,
  }) async {
    final found = <KmRotationBlocker>[];
    for (final space in spaces) {
      // An invitation holds no key and no bundle: there is nothing of it to move
      if (space.state != 'confirmed') continue;
      final issue = space.chained ? await _blocker(space, account, losing) : await _unchained(space, account);
      if (issue != null) {
        found.add((issue: issue, space: space.id));
      } else if (!space.chained) {
        reconfirm?.add(space.id);
      }
    }
    return found;
  }

  /// A space the server says has no history. One this device has a history of never counts as such. Otherwise it does not
  /// stand in the way while another confirmed Owner or Admin can confirm this account again.
  Future<KmRotationIssue?> _unchained(KmRotationSpace space, KmAccount account) async {
    final reader = spaceSync(space.id, account);
    if (await reader.loadAnchor(space.id) != null) return KmRotationIssue.spaceUnchecked;
    final listed = await members?.call(space.id) ?? const <KmRotationMember>[];
    final owner = listed.any((member) => member.user == account.accountId && member.role == 'owner');
    final another = listed.any(
      (member) =>
          member.user != account.accountId && member.state == 'confirmed' && (member.role == 'owner' || (member.role == 'admin' && !owner)),
    );
    return another ? null : KmRotationIssue.spaceWithoutChain;
  }

  Future<KmRotationIssue?> _blocker(KmRotationSpace space, KmAccount account, List<String>? losing) async {
    final reader = spaceSync(space.id, account);
    final SpaceState state;
    try {
      state = await reader.chainState();
      if (!await reader.isCompared()) return KmRotationIssue.spaceNotCompared;
    } on SpaceSyncError {
      return KmRotationIssue.spaceNotCompared;
    }
    final me = account.accountId;
    final member = state.member(me);
    final bundle = member?.bundle;
    if (member == null || bundle == null) return null;
    if (!constantTimeEquals(bundle.bytes, account.publicBundle.bytes)) return KmRotationIssue.spaceOlderKeys;
    // A marked key is never sealed again, and while the space key is marked none is. A key only this account holds would
    // then be lost with the old key, and a marked key this account may replace is replaced before the vault key
    final spaceKey = const KeyRef.space();
    final writable = !state.spaceKeyMarked || (state.holds(spaceKey, me) && _mayReplace(state, spaceKey, member));
    var lost = false;
    for (final key in _keys(state)) {
      final marked = state.isMarked(key);
      if (marked && writable && state.holds(key, me) && _mayReplace(state, key, member)) return KmRotationIssue.spaceKeysPending;
      // A key the chain gives this account no right to is nothing it could lose
      if (!(marked || state.spaceKeyMarked) || !_isMine(state, key, me)) continue;
      if (!_heldByAnother(state, key, me)) return KmRotationIssue.spaceKeysPending;
      lost = true;
    }
    if (lost) losing?.add(space.id);
    return null;
  }

  /// Whether the space [space] still counts [account] as a confirmed member, by its verified history. For a space this
  /// device knows and the server didn't list: only the answer that there is no such space for this account, or a history
  /// that checks out without it, says it left.
  Future<bool> isMember(String space, KmAccount account) async {
    try {
      final state = await spaceSync(space, account).chainState();
      return state.member(account.accountId)?.isConfirmed ?? false;
    } on SpaceSyncError {
      return true;
    } on KmError catch (e) {
      if (e.problem == KmProblem.sessionEnded || e.problem == KmProblem.network) rethrow;
      return e.status != 404;
    }
  }

  /// Moves each of [spaces] from [oldAccount]'s keys to [newAccount]'s. Answers the spaces that still need the old
  /// keys, each with why, and those with a key this account can't open until another replaces it. Run again, it does
  /// only what is left.
  Future<({List<KmRotationSpaceIssue> pending, List<String> losing})> move(
    List<KmRotationSpace> spaces, {
    required KmAccount oldAccount,
    required KmAccount newAccount,
    void Function(int done)? onSpace,
  }) async {
    final pending = <KmRotationSpaceIssue>[];
    final losing = <String>[];
    var done = 0;
    for (final space in spaces) {
      if (space.state == 'confirmed') {
        try {
          final (:reason, :lost) = await _move(space, oldAccount, newAccount);
          if (reason != null) pending.add((space: space.id, reason: reason, items: const []));
          if (lost) losing.add(space.id);
        } on KmError catch (e) {
          if (e.problem == KmProblem.sessionEnded) rethrow;
          pending.add(_why(space.id, e));
        } on Object catch (e) {
          pending.add(_why(space.id, e));
        }
      }
      onSpace?.call(++done);
    }
    return (pending: pending, losing: losing);
  }

  /// [error], met in [space], as the result says it.
  static KmRotationSpaceIssue _why(String space, Object error) => (
    space: space,
    reason: switch (error) {
      KeyReplacementError(problem: KeyReplacementProblem.unreadable) => KmRotationSpaceReason.unreadableItems,
      SpaceSyncError(issue: SpaceSyncIssue.membersReturned) => KmRotationSpaceReason.membersReturned,
      SpaceSyncError() => KmRotationSpaceReason.needsSync,
      SpaceActionError(problem: SpaceActionProblem.homeAway) || KmError(problem: KmProblem.network) => KmRotationSpaceReason.unreachable,
      _ => KmRotationSpaceReason.failed,
    },
    items: error is KeyReplacementError ? [...error.items] : const [],
  );

  /// Gives new keys to each of [spaces] where [account] (the new keys) is an Owner or an Admin. [had] keeps, by space, the
  /// version each key had when first tried, so that a run made again replaces no key twice; [keep] stores it before the
  /// keys are replaced. [onBatch] counts the items of the space in hand as they are written again. Answers the spaces
  /// still to do, each with why, and those an Owner has to do.
  Future<({List<String> done, List<KmRotationSpaceIssue> pending, List<String> ask})> replace(
    List<KmRotationSpace> spaces,
    KmAccount account, {
    required Map<String, Map<String, int>> had,
    required Future<void> Function() keep,
    void Function(int done, int total)? onBatch,
  }) async {
    final done = <String>[];
    final pending = <KmRotationSpaceIssue>[];
    final ask = <String>[];
    final me = account.accountId;
    for (final space in spaces) {
      if (space.state != 'confirmed') continue;
      if (!space.chained) {
        ask.add(space.id);
        continue;
      }
      try {
        final reader = spaceSync(space.id, account);
        reader.requireHome();
        var state = await reader.chainState();
        final member = state.member(me);
        if (member == null || !member.isConfirmed) continue;
        if (member.role != SpaceRole.owner && member.role != SpaceRole.admin) {
          ask.add(space.id);
          continue;
        }
        final versions = had[space.id] ??= {
          for (final key in _keys(state))
            if (state.entitled(key).contains(me)) key.wire: state.keyVersionOf(key)!,
        };
        await keep();
        Set<KeyRef> due(SpaceState state) => {
          for (final key in _keys(state))
            if (versions[key.wire] == state.keyVersionOf(key) && state.entitled(key).contains(me)) key,
        };
        await reader.replaceKeys(now: reader.clock().millisecondsSinceEpoch, readNames: reader.readNames, unmarked: due, onBatch: onBatch);
        state = await reader.chainState();
        // A key this account may not replace (a collection it can only read) is for someone else
        if (due(state).isNotEmpty) ask.add(space.id);
        done.add(space.id);
      } on KeyReplacementError catch (e) {
        // What this account can't replace, as a key it was never sealed again, another Owner can
        if (e.problem == KeyReplacementProblem.notAllowed) {
          ask.add(space.id);
        } else {
          pending.add(_why(space.id, e));
        }
      } on KmError catch (e) {
        if (e.problem == KmProblem.sessionEnded) rethrow;
        pending.add(_why(space.id, e));
      } on Object catch (e) {
        pending.add(_why(space.id, e));
      }
    }
    return (done: done, pending: pending, ask: ask);
  }

  /// Why [space] still needs the old keys, if it does, and whether it holds a key the new ones don't open.
  Future<({KmRotationSpaceReason? reason, bool lost})> _move(KmRotationSpace space, KmAccount oldAccount, KmAccount newAccount) async {
    // A space with no history holds no old bundle to replace: its keys come back when another Owner or Admin confirms
    // the account again. One this device has a history of is not such a space
    if (!space.chained) {
      final known = await spaceSync(space.id, oldAccount).loadAnchor(space.id) != null;
      return (reason: known ? KmRotationSpaceReason.needsSync : null, lost: false);
    }
    // Read and opened as the old keys: they are what the chain's boxes are sealed to
    final reader = spaceSync(space.id, oldAccount);
    final me = newAccount.accountId;
    reader.requireHome();
    final state = await reader.chainState();
    if (!await reader.isCompared()) return (reason: KmRotationSpaceReason.needsSync, lost: false);
    final bundle = state.member(me)?.bundle;
    if (bundle == null) return (reason: null, lost: false);
    final base = reader.actions();
    SpaceActions signedBy(Future<SignedChainEntry> Function(SpaceChainEntry entry) sign) =>
        SpaceActions(account: me, readChain: base.readChain, openKeyring: base.openKeyring, append: base.append, sign: sign, now: base.now);
    final next = newAccount.publicBundle;
    if (!constantTimeEquals(bundle.bytes, next.bytes)) {
      if (!constantTimeEquals(bundle.bytes, oldAccount.publicBundle.bytes)) return (reason: KmRotationSpaceReason.olderKeys, lost: false);
      // While the space's list still verifies under the keys recorded. Tried once more: a record left behind the served
      // list is refused here once the keys are replaced
      await _forTheList(() => reader.keepList(now: reader.clock().millisecondsSinceEpoch), tries: 2);
      final signature = await signBundle(next, newAccount.sig1PrivateKey);
      await signedBy((entry) async {
        final old = await reader.signRecord(entry, oldAccount.sig1PrivateKey);
        final cosigned = await reader.signRecord(entry, newAccount.sig1PrivateKey);
        return SignedChainEntry(entry, old.signature, cosignature: cosigned.signature);
      }).run((state) async {
        final recorded = state.member(me)?.bundle;
        if (recorded == null || constantTimeEquals(recorded.bytes, next.bytes)) return null;
        return ChainAction(
          entry: buildRekey(state: state, account: me, bundle: next, bundleSignature: signature, at: base.now()),
        );
      });
    }
    final after = await signedBy((entry) => reader.signRecord(entry, newAccount.sig1PrivateKey)).shareKeys();
    // A list under the old key is taken only by a device that holds it already
    final signer = spaceSync(space.id, newAccount);
    await _forTheList(() => signer.signListAgain(now: signer.clock().millisecondsSinceEpoch));
    var lost = false;
    for (final key in _keys(after)) {
      if (!_isMine(after, key, me) || after.covered(key, me)) continue;
      // Done once no key would be lost with the old private keys
      if (!_heldByAnother(after, key, me)) {
        final marked = after.isMarked(key) || after.spaceKeyMarked;
        return (reason: marked ? KmRotationSpaceReason.keysMarked : KmRotationSpaceReason.failed, lost: false);
      }
      lost = true;
    }
    return (reason: null, lost: lost);
  }

  /// Runs [step] on a space's list, up to [tries] times until it goes through. A failure fails no replacement: a later
  /// sync of the space, on a device that holds the list, signs it.
  static Future<void> _forTheList(Future<void> Function() step, {int tries = 1}) async {
    for (var left = tries; left > 0; left--) {
      try {
        return await step();
      } on Object {
        // Tried again, else left to the next sync of the space
      }
    }
  }

  /// The recovery key the space's verified chain gives for the record [keySeq], or null.
  Future<List<int>?> recoveryKey(String space, int keySeq, KmAccount account) async {
    final reader = spaceSync(space, account);
    try {
      final state = await reader.chainState();
      if (!await reader.isCompared() || state.recoveryKeySeq != keySeq) return null;
      return state.recoveryKey;
    } on SpaceSyncError {
      return null;
    }
  }

  Iterable<KeyRef> _keys(SpaceState state) => [const KeyRef.space(), for (final id in state.collections.keys) KeyRef.collection(id)];

  /// Whether [account] holds [key] and the chain gives it a right to it.
  bool _isMine(SpaceState state, KeyRef key, String account) => state.holds(key, account) && state.entitled(key).contains(account);

  /// Whether another confirmed member has [key] sealed to its keys and, for a marked key, may replace it.
  bool _heldByAnother(SpaceState state, KeyRef key, String account) => state.members.values.any(
    (member) =>
        member.id != account &&
        member.isConfirmed &&
        state.covered(key, member.id) &&
        (!state.isMarked(key) || _mayReplace(state, key, member)),
  );

  /// As a key replacement picks it: the space key is an Owner's or an Admin's to replace, a collection's takes edit.
  bool _mayReplace(SpaceState state, KeyRef key, SpaceMember member) => key.isSpace
      ? member.role == SpaceRole.owner || member.role == SpaceRole.admin
      : state.accessOf(member.id, key.collection!)?.edit ?? false;
}

/// The `rekey` of [account] to [bundle] (the account's registered one, byte for byte) with its self-signature.
SpaceChainEntry buildRekey({
  required SpaceState state,
  required String account,
  required KeyBundle bundle,
  required List<int> bundleSignature,
  required int at,
}) => SpaceChainEntry(
  space: state.space,
  seq: state.nextSeq,
  prev: state.headHash ?? chainGenesisLink,
  epoch: state.epoch,
  at: at,
  by: account,
  kind: ChainKind.rekey,
  body: {'bundle': b64urlEncode(bundle.bytes), 'bundleSignature': b64urlEncode(bundleSignature)},
);
