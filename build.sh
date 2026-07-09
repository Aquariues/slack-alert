#!/usr/bin/env bash
# build.sh — Package the CVE Alert Lambda function into a deployment ZIP.
#
# Usage:
#   bash slack-alert/build.sh
#
# Output:
#   slack-alert/cve-alert.zip  (~20-30 MB)
#
# Requirements:
#   pip (Python 3.12 recommended to match the Lambda runtime)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="$SCRIPT_DIR/build"
ZIP_PATH="$SCRIPT_DIR/cve-alert.zip"

echo "==> Cleaning previous build..."
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR"

echo "==> Installing Python dependencies (Linux x86_64 wheels)..."
pip install \
  --quiet \
  --target "$BUILD_DIR" \
  --platform manylinux2014_x86_64 \
  --implementation cp \
  --python-version 3.12 \
  --only-binary=:all: \
  -r "$SCRIPT_DIR/requirements.txt"

echo "==> Copying Lambda source and bundled assets..."
cp "$SCRIPT_DIR/lambda_function.py"   "$BUILD_DIR/"
# Copy entire libs/ tree (project-a/, project-b/, ...) preserving structure
cp -r "$SCRIPT_DIR/libs"              "$BUILD_DIR/"

echo "==> Creating deployment ZIP..."
rm -f "$ZIP_PATH"
(cd "$BUILD_DIR" && zip -r "$ZIP_PATH" . -x "*.pyc" -x "*/__pycache__/*" -q)

SIZE="$(du -sh "$ZIP_PATH" | cut -f1)"
echo ""
echo "Built: $ZIP_PATH  ($SIZE)"
echo ""
echo "Deploy with:"
echo "  aws lambda update-function-code \\"
echo "    --function-name CVEAlertFunction \\"
echo "    --zip-file fileb://$ZIP_PATH \\"
echo "    --region YOUR-REGION"
