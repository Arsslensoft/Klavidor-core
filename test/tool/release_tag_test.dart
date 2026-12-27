@TestOn('vm && !windows')
library;

import 'dart:convert';
import 'dart:io';

import 'package:test/test.dart';

/// The first word of each command in the `run:` blocks of [yaml]: what a runner starts.
List<String> _commands(String yaml) {
  final commands = <String>[];
  var block = -1;
  for (final line in const LineSplitter().convert(yaml)) {
    if (line.trimLeft().startsWith('#')) continue;
    final run = RegExp(r'^ *(?:- )?run: *(.*)$').firstMatch(line);
    var script = '';
    if (run != null) {
      final value = run.group(1)!;
      block = value.startsWith('|') || value.startsWith('>') ? line.indexOf('run:') : -1;
      if (block < 0) script = value;
    } else if (block >= 0 && (line.trim().isEmpty || line.length - line.trimLeft().length > block)) {
      script = line;
    } else {
      block = -1;
    }
    for (final command in script.split(RegExp(r'&&|\|\||;|\||\$\('))) {
      final words = command.trim().split(RegExp(r'\s+'));
      final first = words.skipWhile((word) => RegExp(r'^(if|then|else|!|sudo|exec|time|env|\w+=.*)$').hasMatch(word));
      if (first.isNotEmpty) commands.add(first.first.replaceAll('"', '').replaceFirst(RegExp(r'^\./'), ''));
    }
  }
  return commands;
}

/// .github/scripts/check-release-tag.sh, run in a repository made for it.
void main() {
  final script = File('.github/scripts/check-release-tag.sh').absolute.path;
  late Directory repo;

  String git(List<String> arguments) {
    final result = Process.runSync('git', [
      for (final setting in ['user.name=t', 'user.email=t@example.com', 'commit.gpgsign=false', 'tag.gpgsign=false']) ...['-c', setting],
      ...arguments,
    ], workingDirectory: repo.path);
    expect(result.exitCode, 0, reason: 'git ${arguments.join(' ')}: ${result.stderr}');
    return (result.stdout as String).trim();
  }

  String commit(String message) {
    git(['commit', '-q', '--allow-empty', '-m', message]);
    return git(['rev-parse', 'HEAD']);
  }

  int check(String tag, String built) =>
      Process.runSync('bash', [script, tag], workingDirectory: repo.path, environment: {'GITHUB_SHA': built}).exitCode;

  setUp(() {
    repo = Directory.systemTemp.createTempSync('release_tag');
    git(['init', '-q']);
  });

  tearDown(() => repo.deleteSync(recursive: true));

  test('only a tag on the commit the run built, and that commit on main', () {
    final first = commit('one');
    final second = commit('two');
    git(['update-ref', 'refs/remotes/origin/main', second]);
    git(['tag', '-a', 'v1.0.0', '-m', 'one', second]);
    expect(check('v1.0.0', second), 0);
    expect(check('v1.0.0', first), isNot(0));
    expect(check('v2.0.0', second), isNot(0));
    git(['checkout', '-q', first]);
    final aside = commit('aside');
    git(['tag', '-a', 'v1.0.1', '-m', 'aside', aside]);
    expect(check('v1.0.1', aside), isNot(0));
  });

  test('every script a workflow runs by its path is executable in the repository', () {
    final listed = Process.runSync('git', ['ls-files', '-s']);
    expect(listed.exitCode, 0, reason: '${listed.stderr}');
    // "<mode> <hash> <stage>\t<path>"
    final modes = {for (final line in const LineSplitter().convert(listed.stdout as String)) line.split('\t').last: line.split(' ').first};
    final run = {
      for (final file in Directory('.github').listSync(recursive: true).whereType<File>().where((file) => file.path.endsWith('.yml')))
        for (final command in _commands(file.readAsStringSync()))
          // A list in a run block can start a line with any file's name: scripts only
          if (modes.containsKey(command) && RegExp(r'\.(sh|py|mjs)$').hasMatch(command)) command,
    };
    expect(run, contains('.github/scripts/check-release-tag.sh'));
    expect([
      for (final path in run)
        if (modes[path] != '100755') path,
    ], isEmpty);
  });

  test('the Release workflow checks the tag before it releases', () {
    final workflow = File('.github/workflows/release.yml').readAsStringSync();
    expect(workflow, contains(r'.github/scripts/check-release-tag.sh "${TAG}"'));
    expect(workflow, isNot(contains('ref: refs/tags/')));
  });
}
