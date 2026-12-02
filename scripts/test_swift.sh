#!/bin/bash
set -euo pipefail
TASK_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TASK_TEST_BUILD="$(mktemp -d "${TMPDIR:-/tmp}/mfa-swift-tests.XXXXXX")"
trap 'rm -rf "$TASK_TEST_BUILD"' EXIT
swiftc -parse-as-library -framework AppKit -framework ApplicationServices \
    -o "$TASK_TEST_BUILD/browser-tests" \
    "$TASK_ROOT/app/Sources/BrowserSetup.swift" "$TASK_ROOT/app/Sources/ChromeProfileAccess.swift" \
    "$TASK_ROOT/tests/swift/BrowserSetupTests.swift"
"$TASK_TEST_BUILD/browser-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics \
    -o "$TASK_TEST_BUILD/view-model-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/OnboardingViewModelTests.swift"
"$TASK_TEST_BUILD/view-model-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics \
    -o "$TASK_TEST_BUILD/source-discovery-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/SourceDiscoveryTests.swift"
"$TASK_TEST_BUILD/source-discovery-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics \
    -o "$TASK_TEST_BUILD/source-inventory-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/SourceInventoryTests.swift"
"$TASK_TEST_BUILD/source-inventory-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics \
    -o "$TASK_TEST_BUILD/checkpoint-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/MigrationCheckpointTests.swift"
"$TASK_TEST_BUILD/checkpoint-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics -framework Security \
    -o "$TASK_TEST_BUILD/bootstrap-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/AuthN8ProvisioningTests.swift"
"$TASK_TEST_BUILD/bootstrap-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics -framework Security \
    -o "$TASK_TEST_BUILD/signin-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/AuthN8SignInTests.swift"
"$TASK_TEST_BUILD/signin-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics -framework Security \
    -o "$TASK_TEST_BUILD/phone-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/PhoneConnectionTests.swift"
"$TASK_TEST_BUILD/phone-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics -framework Security \
    -o "$TASK_TEST_BUILD/source-signin-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/SourceSignInTests.swift"
"$TASK_TEST_BUILD/source-signin-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics -framework Security \
    -framework Vision -framework ScreenCaptureKit \
    -o "$TASK_TEST_BUILD/service-credentials-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/ServiceCredentialStoreTests.swift"
"$TASK_TEST_BUILD/service-credentials-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics -framework Security \
    -framework Vision -framework ScreenCaptureKit \
    -o "$TASK_TEST_BUILD/desktop-control-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/DesktopControlTests.swift"
"$TASK_TEST_BUILD/desktop-control-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics -framework Security \
    -framework Vision -framework ScreenCaptureKit \
    -o "$TASK_TEST_BUILD/slack-password-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/SlackPasswordRecoveryTests.swift"
"$TASK_TEST_BUILD/slack-password-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics -framework Security \
    -framework Vision -framework ScreenCaptureKit \
    -o "$TASK_TEST_BUILD/startup-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/StartupAutomationTests.swift"
"$TASK_TEST_BUILD/startup-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics -framework Security \
    -framework Vision -framework ScreenCaptureKit \
    -o "$TASK_TEST_BUILD/consecutive-code-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/ConsecutiveAuthenticatorCodesTests.swift"
"$TASK_TEST_BUILD/consecutive-code-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics -framework Security \
    -o "$TASK_TEST_BUILD/source-code-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/SourceCodeTransportTests.swift"
"$TASK_TEST_BUILD/source-code-tests"
swiftc -parse-as-library -D ONBOARDING_TESTS -framework SwiftUI -framework AppKit \
    -framework ApplicationServices -framework CoreGraphics -framework Security \
    -framework Vision -framework ScreenCaptureKit -o "$TASK_TEST_BUILD/transfer-tests" \
    "$TASK_ROOT"/app/Sources/*.swift "$TASK_ROOT/tests/swift/AuthenticatorTransferTests.swift"
"$TASK_TEST_BUILD/transfer-tests"
