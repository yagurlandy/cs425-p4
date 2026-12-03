#include "lab.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif



static void usage(void)
{
    printf("Usage: myapp [-s] <capture>\n\n");
    printf("  -s         print only the flow summary\n");
    printf("  <capture>  a pcap file of Ethernet frames\n");
}

static int read_file(const char *path, uint8_t **data, size_t *length)
{
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return 0;
    }

    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return 0;
    }

    long size = ftell(file);
    if (size < 0) {
        fclose(file);
        return 0;
    }

    rewind(file);

    *length = (size_t)size;
    *data = malloc(*length == 0 ? 1 : *length);

    if (*data == NULL) {
        fclose(file);
        return 0;
    }

    if (fread(*data, 1, *length, file) != *length) {
        free(*data);
        *data = NULL;
        fclose(file);
        return 0;
    }

    fclose(file);
    return 1;
}

int main(int argc, char **argv)
{
    if (argc == 1) {
        usage();
        return 0;
    }

    int summary_only = 0;
    int option;

    while ((option = getopt(argc, argv, "s")) != -1) {
        if (option == 's') {
            summary_only = 1;
        } else {
            usage();
            return 1;
        }
    }

    if (optind != argc - 1) {
        usage();
        return 1;
    }

    uint8_t *data = NULL;
    size_t length = 0;

    if (!read_file(argv[optind], &data, &length)) {
        fprintf(stderr, "Cannot read capture file\n");
        return 2;
    }

    
    int result = process_capture(
        data,
        length,
        summary_only != 0,
        stdout
    );

    free(data);
    return result;

}