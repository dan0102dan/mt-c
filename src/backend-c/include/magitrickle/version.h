#ifndef MAGITRICKLE_VERSION_H
#define MAGITRICKLE_VERSION_H

/* Injected by the build (-DMT_VERSION="..."); mirrors Go's
 * constant.Version behaviour, including the "unattached" dev default. */
#ifndef MT_VERSION
#define MT_VERSION "unattached"
#endif

/* Disposable upgrade-test builds can report a synthetic binary version while
 * persisting the source release's supported configuration version (D-98).
 * Normal builds retain Go's version-on-save behaviour, including dev builds. */
#ifndef MT_CONFIG_VERSION
#define MT_CONFIG_VERSION MT_VERSION
#endif

#endif /* MAGITRICKLE_VERSION_H */
