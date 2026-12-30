# Additional permissions under section 7 of the GNU AGPL v3

Klavidor-core is free software under the [GNU Affero General Public License, version 3 only](LICENSE) (the
"AGPL"). Its copyright holders add the two permissions below, as section 7 of the AGPL allows.

## 1. Google's libraries

If you modify Klavidor-core, or any covered work, by linking or combining it with one or more of the Google
Libraries (or a modified version of them), containing parts covered by the terms of their own
licences, the copyright holders of Klavidor-core grant you additional permission to convey the resulting
work. The Corresponding Source for a non-source form of such a combination does not have to include
the source code of the Google Libraries.

The "Google Libraries" are:

- Google ML Kit: the libraries that Google publishes as `com.google.mlkit`, and the libraries and models
  they depend on that Google publishes under the ML Kit Terms of Service or the Android Software
  Development Kit License;
- the client libraries of Google Play services: those that Google publishes as `com.google.android.gms`.

## 2. App stores

You may convey a covered work in object code form through an App Store, although its standard terms, or
the technical measures it applies to the copies it delivers, restrict the recipients in ways that the
AGPL does not allow. The copyright holders of Klavidor-core do not treat those terms and measures as a breach
of the AGPL by you, as long as:

- you comply with the AGPL in every other respect, and add no restriction of your own;
- you offer the Corresponding Source of that version under the AGPL, at no charge, in a place that anyone can
  reach without an account at the App Store and without agreeing to its terms;
- the work, or its page in the App Store, says that it is under the AGPL and where that source is.

An "App Store" is a service that somebody else runs to deliver apps to the public or to testers, such as the
Apple App Store, TestFlight and Google Play. This permission is for the copies the App Store delivers. It
adds no restriction to the source code, or to copies obtained in any other way.

## What stays as it is

- The AGPL covers everything else in full. Whoever conveys the app still has to offer the source code of
  Klavidor-core, with their changes.
- This grants no right to the Google Libraries themselves: Google's terms apply to them.
- The code of other people in this repository keeps its own licence ([THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt) has it).
- When you convey a copy of Klavidor-core, you may remove these permissions from that copy, or from any
  part of it (section 7 of the AGPL). You may leave them out of your own changes to a copy of yours. A
  change sent to this repository comes with them: see [CONTRIBUTING.md](CONTRIBUTING.md).

## Why they are here

Klavidor-core contains none of these libraries. The [Klavidor app](https://github.com/Arsslensoft/Klavidor)
includes Klavidor-core, and its version for Google Play also includes ML Kit and Google Play services.
Both are closed: nobody but Google can give their source code, which the AGPL would otherwise ask of
whoever distributes the combination.

The app stores add terms and technical measures of their own to what they deliver, such as limits on the
devices an app may be used on. The AGPL allows no such further restrictions, and whoever publishes an app
there cannot change them.
