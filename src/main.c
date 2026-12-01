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

    PcapReader reader = {0};
    PcapStatus status = pcap_open(&reader, data, length);

    if (status != PCAP_OK) {
        fprintf(stderr, "Invalid pcap header (status=%d)\n", status);
        free(data);
        return 2;
    }

    PcapRecord record = {0};
    size_t frame = 0;

    FlowTable flows;
    flow_table_init(&flows);

    uint32_t first_seconds = 0;
    uint32_t first_microseconds = 0;

    while ((status = pcap_next(&reader, &record)) == PCAP_OK) {
        frame++;

        if (frame == 1) {
            first_seconds = record.timestamp_seconds;
            first_microseconds = record.timestamp_microseconds;
        }


        uint8_t protocol = 0;
        uint8_t source_ip[4] = {0};
        uint8_t destination_ip[4] = {0};
        uint16_t source_port = 0;
        uint16_t destination_port = 0;

        if (extract_flow(
                record.data,
                (size_t)record.captured_length,
                (size_t)record.original_length,
                &protocol,
                source_ip,
                &source_port,
                destination_ip,
                &destination_port)) {

            if (!flow_table_add(
                    &flows,
                    protocol,
                    source_ip,
                    source_port,
                    destination_ip,
                    destination_port,
                    record.original_length)) {
                fprintf(stderr, "Failed to record flow\n");
                flow_table_free(&flows);
                free(data);
                return 2;
            }
        }

        if (!summary_only) {
            char description[256];

            decode_frame(
                record.data,
                (size_t)record.captured_length,
                (size_t)record.original_length,
                description,
                sizeof(description)
            );

            double elapsed =
                (double)(record.timestamp_seconds -
                        first_seconds) +
                ((double)record.timestamp_microseconds -
                (double)first_microseconds) / 1000000.0;

            printf("%zu %.6f %s\n",
                frame, elapsed, description);
        }
    }

    if (status != PCAP_END) {
        fprintf(stderr,
                "Malformed pcap record at frame %zu (status=%d)\n",
                frame + 1,
                status);

        flow_table_free(&flows);
        free(data);
        return 2;
    }

    if (!summary_only) {
        printf("\n");
    }

    flow_table_print(&flows, stdout);
    flow_table_free(&flows);
    free(data);

    return 0;

}