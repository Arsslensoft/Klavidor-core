/// A website rule written in a note or a custom field: under a label that says its kind, so that it is read back as it was.
library;

import 'dart:convert';

import 'package:collection/collection.dart';

import '../../models/website_rule.dart';
import 'reading.dart';

/// The keys a rule is written under: an address on the default rule, one that is never filled, and any other rule.
const ruleKeys = ['website', 'neverFill', 'websiteRule'];

/// The word before the address under `websiteRule`, the same in every language.
const _ruleWords = {
  WebsiteMatch.baseDomain: 'baseDomain',
  WebsiteMatch.host: 'host',
  WebsiteMatch.startsWith: 'startsWith',
  WebsiteMatch.exact: 'exact',
  WebsiteMatch.regularExpression: 'regex',
};

/// [rule] as a value: the address alone, `word address`, or for what those can't say (a kind or members of a later version) its
/// JSON.
({String key, String value}) writtenRule(WebsiteRule rule) {
  final uri = rule.uri;
  if (rule.extra.isEmpty && uri == uri.trim() && !uri.contains(lineBreak)) {
    if (rule.match == null && isWebsite(uri)) return (key: 'website', value: uri);
    if (rule.match == WebsiteMatch.never && !uri.contains(' ')) return (key: 'neverFill', value: uri);
    if (_ruleWords[rule.match] case final word?) return (key: 'websiteRule', value: '$word $uri');
  }
  return (key: 'websiteRule', value: jsonEncode(rule.toJson()));
}

/// The rule [value] says under [key], one of [ruleKeys], or null when it says none.
WebsiteRule? readRule(String key, String value) {
  if (key == 'website') return isWebsite(value) ? WebsiteRule(value) : null;
  if (key == 'neverFill') return value.contains(' ') ? null : WebsiteRule(value, match: WebsiteMatch.never);
  if (value.startsWith('{')) {
    try {
      final json = jsonDecode(value);
      return json is Map<String, Object?> && json['uri'] is String ? WebsiteRule.fromJson(json) : null;
    } on FormatException {
      return null;
    }
  }
  final space = value.indexOf(' ');
  if (space < 0) return null;
  final word = value.substring(0, space);
  final match = _ruleWords.entries.firstWhereOrNull((entry) => entry.value == word)?.key;
  final uri = value.substring(space + 1).trim();
  return match == null || uri.isEmpty ? null : WebsiteRule(uri, match: match);
}
