#ifndef MAGITRICKLE_VERSION_H
#define MAGITRICKLE_VERSION_H

/* Injected by the build (-DMT_VERSION="..."); mirrors Go's
 * constant.Version behaviour, including the "unattached" dev default. */
#ifndef MT_VERSION
#define MT_VERSION "unattached"
#endif

/* Persisted YAML format, independent of the application/package version.
 * Change only when the configuration format changes (D-99). */
#define MT_CONFIG_VERSION "0.8.8"

#endif /* MAGITRICKLE_VERSION_H */
