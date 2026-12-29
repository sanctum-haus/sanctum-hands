BUNDLE_NAME := Sanctum Hands.app
BUNDLE_ID   := haus.sanctum.hands
APP_DIR     := build/$(BUNDLE_NAME)
# Your own signing name goes into house.mk. "-" signs for this Mac only.
-include house.mk
SIGN_ID     ?= -
LEAN        ?= $(or $(shell command -v lean),/opt/homebrew/bin/lean)

.PHONY: check lean test build icon sign verify clean

check: lean test

lean:
	$(LEAN) constitution/HandsLaw.lean

test:
	swift test

build:
	swift build -c release
	rm -rf "$(APP_DIR)"
	mkdir -p "$(APP_DIR)/Contents/MacOS" "$(APP_DIR)/Contents/Resources"
	cp .build/release/sanctum-handsd "$(APP_DIR)/Contents/MacOS/SanctumHands"
	cp bundle-resources/Info.plist "$(APP_DIR)/Contents/Info.plist"
	cp bundle-resources/AppIcon.icns "$(APP_DIR)/Contents/Resources/AppIcon.icns"
	chmod 755 "$(APP_DIR)/Contents/MacOS/SanctumHands"

# The icon: draw in bundle-resources/AppIcon.svg, then "make icon" writes AppIcon.icns.
icon:
	rm -rf build/AppIcon.iconset && mkdir -p build/AppIcon.iconset
	sips -s format png bundle-resources/AppIcon.svg --out build/AppIcon.png > /dev/null
	for s in 16 32 128 256 512; do \
	  sips -z $$s $$s build/AppIcon.png --out build/AppIcon.iconset/icon_$${s}x$${s}.png > /dev/null; \
	  sips -z $$((s * 2)) $$((s * 2)) build/AppIcon.png --out build/AppIcon.iconset/icon_$${s}x$${s}@2x.png > /dev/null; \
	done
	iconutil -c icns build/AppIcon.iconset -o bundle-resources/AppIcon.icns

sign: build
	codesign --force --options runtime --timestamp \
	  --entitlements bundle-resources/SanctumHands.entitlements \
	  --sign "$(SIGN_ID)" "$(APP_DIR)"
	codesign --verify --deep --strict --verbose=2 "$(APP_DIR)"

clean:
	rm -rf build .build
