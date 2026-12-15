# LibYAML: src/*.c with the config.h that configure would write (version only).
VERSIONS="0.1.4 0.1.5 0.1.6 0.1.7 0.2.2 0.2.5"
APPS="yaml_lint yaml_emit yaml_load"
fetch() {
  for v in $VERSIONS; do get yaml-$v.tar.gz https://pyyaml.org/download/libyaml/yaml-$v.tar.gz; done
}
# build_lib <toolchain> <cc> <flags> <version> <dir>
build_lib() {
  s=$5/src; cp -r /src/yaml-$4 "$s"
  maj=${4%%.*}; rest=${4#*.}; min=${rest%%.*}; pat=${rest#*.}
  printf '#define YAML_VERSION_MAJOR %s\n#define YAML_VERSION_MINOR %s\n#define YAML_VERSION_PATCH %s\n#define YAML_VERSION_STRING "%s"\n' \
    "$maj" "$min" "$pat" "$4" > "$s/config.h"
  # relative source names, so assert() strings carry src/api.c and not the
  # build directory (which names the version)
  (cd "$s" && compile_all "$2" "$3" "$5/obj" "-DHAVE_CONFIG_H -I. -Iinclude" src/*.c)
  ar rcs "$5/lib.a" "$5"/obj/*.o
  rm -rf "$s" "$5/obj"
  APP_INC="-I/src/yaml-$4/include"
}
