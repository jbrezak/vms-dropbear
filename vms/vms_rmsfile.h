/* File access for scp (vms/doc/scp.md 2): files are sent and stored as byte streams over RMS.
 *
 * A file received is stored byte for byte: STREAM_LF if its first bytes look like text, else fixed 512-byte records with an exact end of file.
 * A file sent is read as stored, except that VAR and VFC files with carriage control are converted to LF text. */
#ifndef VMS_RMSFILE_H
#define VMS_RMSFILE_H

struct vms_rf;

/* Every function reports failure as -1 or NULL; vms_rf_error() then describes it. */
const char *vms_rf_error(void);

/* Names, by the rules in vms/doc/scp.md.
 * out: at least 80 bytes. vms_rf_name(): one component of another system's path into an ODS-2 "NAME.TYPE" (or a directory name); -1 if it
 * cannot be stored. vms_rf_name_out(): a VMS "NAME.TYPE;n" into the name to send. */
int vms_rf_name(const char *in, int is_dir, char *out);
void vms_rf_name_out(const char *in, char *out);

/* Writing: the size must be known. vms_rf_close(f, 1) keeps the file; (f, 0), or fewer or more bytes than announced, deletes it. */
struct vms_rf *vms_rf_create(const char *spec, unsigned long size);
int vms_rf_write(struct vms_rf *f, const void *buf, unsigned int len);

/* Reading: *size is the number of bytes vms_rf_read() will deliver; it returns 0 at the end. */
struct vms_rf *vms_rf_open(const char *spec, unsigned long *size);
int vms_rf_read(struct vms_rf *f, void *buf, unsigned int len);

int vms_rf_is_text(const struct vms_rf *f);         /* stored as STREAM_LF, or converted from records */
int vms_rf_close(struct vms_rf *f, int keep);

/* 1 text, 0 binary; `final`: the sample is the whole file (vms_textclass.c). */
int vms_text_classify(const unsigned char *sample, unsigned int len, int final);

#endif
