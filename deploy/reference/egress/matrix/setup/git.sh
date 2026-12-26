#!/bin/sh
# A bare repository served over "dumb" HTTP (plain files plus `git update-server-info`), which is
# what git falls back to when the server does not speak smart HTTP. Cloned by the git client.
set -eu
export HOME=/tmp
work=/tmp/matrix
rm -rf "$work" /fixtures/www/git
mkdir -p "$work" /fixtures/www/git
cd "$work"
git init -q -b main
printf 'eggrd-matrix listed: cloned over https through eggrd\n' > README
git add README
git -c user.name=matrix -c user.email=matrix@example.test commit -qm "the matrix's fixture"
git clone -q --bare "$work" /fixtures/www/git/matrix.git
cd /fixtures/www/git/matrix.git
git update-server-info
chmod -R a+rX /fixtures/www/git
echo "git: /git/matrix.git ($(git rev-parse --short HEAD))"
