set +e
sudo apt-get update -q >/dev/null; sudo apt-get install -qy --no-install-recommends libreoffice-calc libreoffice-impress >/dev/null 2>&1
# fills /tmp/c/<where>/ with files of other programs
git clone -q --depth 1 https://github.com/scanny/python-pptx /tmp/pp
git clone -q --depth 1 --filter=blob:none --sparse https://github.com/LibreOffice/core /tmp/lo; (cd /tmp/lo; git sparse-checkout set sc/qa/unit/data/xlsx sd/qa/unit/data/pptx chart2/qa/extras/data/xlsx chart2/qa/extras/data/pptx oox/qa/unit/data)
git clone -q --depth 1 https://github.com/jmcnamara/XlsxWriter /tmp/xw
for w in pp lo xw; do find /tmp/$w -name '*.xlsx' -o -name '*.pptx' -o -name '*.xltx' -o -name '*.potx' -o -name '*.ppsx' -o -name '*.docx' -o -name '*.dotx' | grep -v '/~' | while read f; do mkdir -p /tmp/c/$w; cp "$f" "/tmp/c/$w/$(echo "${f#/tmp/$w/}" | tr / +)"; done; done
ls /tmp/c; FILES_READ_AT_LEAST="docx=1 xlsx=1 pptx=1" bash scripts/files-are-read-as-others-read-them.sh /tmp/c
