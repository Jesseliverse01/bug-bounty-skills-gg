---
name: moodle-hunting
description: Hunt Moodle LMS installs through the capability and context system that decides everything. Covers system, category, course, module, and user contexts, enrolment and guest access, auth plugins (LDAP, SAML, OAuth2, LTI), web service tokens, plugin and theme surface, pluginfile and draft files, backup and restore, gradebook, question bank, and SCORM or H5P content. Use when scope includes a Moodle site, its mobile web services, or a plugin running on it.
---

# Moodle hunting

Moodle authorization is one idea repeated ten thousand times:
a capability, checked in a context. Contexts nest from system
down through category, course, and module to a single user,
and roles assign capabilities at each level with allow, prevent,
and prohibit. Nearly every payable Moodle bug is a script that
checks the wrong context, checks a weaker capability than the
action needs, or forgets the check entirely because the page
that links to it already checked.

So the hunt is bookkeeping. For every endpoint you touch,
write down which capability it should require and in which
context, then test it as a user who lacks exactly that. A
student account and a teacher account in your own test course
prove more than any scanner run. Add a guest or anonymous
session and, if the program allows, a second course where your
student is not enrolled. Cross-course access is where Moodle
leaks.

## Fingerprint and version

- The login page, theme asset paths, and `MoodleSession`
  cookie name identify Moodle. Release notes files and
  upgrade text under the web root sometimes pin the version;
  theme and plugin asset hashes narrow it further.
- `/admin/environment.xml` and similar admin paths should
  refuse anonymous callers. When they answer, that is a
  configuration disclosure worth one line in a report, rarely
  a finding on its own.
- Enabled auth methods show on the login page. The mobile
  app endpoints and web service availability answer through
  the token and service routes; note whether guest access,
  self-registration, and course self-enrolment are open,
  because they decide what an unauthenticated attacker can
  become.
- Plugin inventory comes from block and module names in
  course pages, editor buttons, repository options in the
  file picker, and report names. Moodle core is heavily
  audited; the long tail of third-party plugins is not, and
  that is where fresh bugs live.

## Capabilities and contexts, the core matrix

Test these boundaries one at a time, as the weaker user:

- Enrolment: a non-enrolled student opening course files,
  forum posts, assignment briefs, and grade items by direct
  URL or id. Hidden courses and hidden activities that still
  serve content to anyone with the link.
- Guest access with and without a course key, and whether
  guest can reach user profiles, participants lists, and
  messaging.
- Role overrides: a capability granted in one course leaking
  into another through a system-context check, and category
  roles applying wider than the category.
- Groups and groupings inside a course: separate-groups mode
  is a privacy boundary students rely on. Forum posts,
  submissions, and participant lists must respect it.
- User context: profile fields set to private, email
  visibility settings, badges, calendar events, and private
  files. Moodle privacy settings have many small surfaces
  and each report or block re-implements them.
- Suspended, deleted, and unenrolled users keeping tokens,
  sessions, or file access after the change.

The classic Moodle IDOR is a numeric id (course, module,
submission, grade, question, file context) accepted without
re-checking enrolment or capability in that object's context.
Sweep ids with the wrong account, then sweep the same ids
through the web service and mobile routes, which sometimes
check less than the web page.

## Files, where Moodle bleeds

- `pluginfile.php` serves files by context id, component,
  and file area. Each component is responsible for its own
  permission callback. A component that serves without
  checking enrolment turns every course file into a public
  URL for anyone who can guess or harvest the path.
- Draft files and the file picker: draft area ids are
  per-user, and a draft file URL shared or guessed should
  die for everyone else. Test draft access across accounts
  before and after the file is saved into a course.
- Assignment submissions, feedback files, and grade exports:
  student A reading student B's submission or feedback is a
  clean, payable privacy break. Teacher-only files in a
  course a student can enumerate are the same shape.
- User pictures, private files, and backup files left in
  course file areas. Course backups (`.mbz`) contain user
  data when built with users included; a backup file a
  student can download is a data breach in one request.
- Repositories and external file sources: server-side fetch
  of a user-supplied URL is SSRF surface, including redirects
  to internal hosts. Upload handling: file type checks,
  antivirus hooks that fail open, and SCORM or H5P packages
  whose extracted content runs in the site origin.

## Auth, SSO, and web services

- Auth plugins decide identity: LDAP bind and search filters
  (injection through username), SAML assertion validation in
  the SAML2 plugin (signature, audience, replay, NameID
  mapping to the wrong local account), OAuth2 issuer login
  linking by unverified email, and LTI launches trusting
  unsigned or weakly signed parameters to create users and
  assign roles. An LTI tool or platform mix-up that lets a
  student arrive as instructor is critical territory.
- Self-registration with email confirmation: token entropy,
  expiry, and whether confirmation can be skipped by calling
  the next step directly. Password reset tokens get the same
  treatment.
- Web services: tokens are per user and per service, and a
  token inherits the user's capabilities in context. Test a
  student token against teacher functions, a token restricted
  to one service against another, and whether IP restriction
  and token expiry are enforced. The mobile service is broad
  by design; the bug is a function returning data its web
  equivalent hides.
- Session handling: `sesskey` is the CSRF token on state
  changing forms. A missing sesskey check on enrolment,
  role assignment, grade editing, or plugin settings is a
  real finding, especially where an admin can be ridden.
  Check session fixation and whether logout kills the token
  side too.

## Plugins, themes, and admin surface

- Plugin install and upgrade are admin features that end in
  code execution by design. The finding is any non-admin path
  to them: a capability granted too low, a CSRF on the install
  form, or a backup restore that smuggles a plugin or a
  config change into a course a teacher controls.
- Backup and restore: restoring a crafted `.mbz` into a
  course is a teacher-level action with admin-level reach
  when the archive carries roles, capabilities, filters, or
  file paths that escape the course. Archive extraction
  (zip slip, symlink following) belongs in the same test.
- Text filters and the Atto or TinyMCE editors render user
  HTML in course pages. Stored XSS through course names,
  forum posts, glossary entries, database activity fields,
  profile descriptions, and question text, aimed at a teacher
  or admin viewer, is the reliable Moodle chain.
- Reports, logs, and analytics: course logs and grade
  reports re-check capabilities in their own way. A report
  that aggregates across courses for a category manager, or
  exports grades for students outside the viewer's courses,
  is an authorization bug with paperwork attached.
- Cron and scheduled tasks run as the system. A task that
  processes user-controlled files or URLs (imports, RSS,
  repository sync) inherits that privilege; check what a
  student-supplied value can make cron fetch or execute.

## Grades, questions, and assessment integrity

Assessment bugs pay when they break the exam, not when they
look untidy: reading quiz questions or correct answers before
or during an attempt, submitting or altering another student's
attempt, grade editing without the grade capability, grade
import accepting rows for students outside the course, and
question bank categories shared wider than intended. Timing
and attempt limits matter only when the bypass changes a
result. Prove with your own two students and your own quiz;
never touch a real cohort's grades.

## Payable versus noise

Payable shape: cross-course or cross-student data access,
submission or grade disclosure, capability checks missing on
write actions, auth plugin account takeover, LTI role
escalation, stored XSS reaching staff, SSRF through
repositories, and restore or plugin paths a non-admin can
reach.

Noise shape: version disclosure, missing headers, username
enumeration on a site with public profiles, self-XSS in your
own course page, and guest seeing a course list the site
publishes on purpose.

Every report names the Moodle version and branch, the plugin
and its version when a plugin is involved, the capability and
context that should have been checked, and the account pair
that proves the boundary break, with the neighbouring surface
that does check correctly as the negative control. Severity in
the program's own language, dupe check separate. A known CVE
in an unpatched plugin is usually the operator's update
problem; a fresh missing capability check in current code is
the finding.
