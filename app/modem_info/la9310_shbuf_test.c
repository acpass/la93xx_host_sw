// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright 2024 NXP
 */

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/time.h>
#include "la9310_modinfo.h"

long long find_time_diff(struct timeval *diff,
		struct timeval *end_time,
		struct timeval *start_time
		)
{
	struct timeval temp_diff;

	if (diff == NULL)
		diff = &temp_diff;

	diff->tv_sec = end_time->tv_sec - start_time->tv_sec;
	diff->tv_usec = end_time->tv_usec - start_time->tv_usec;

	while (diff->tv_usec < 0) {
		diff->tv_usec += 1000000;
		diff->tv_sec -= 1;
	}

	return 1000000LL * diff->tv_sec + diff->tv_usec;

}

int main(int argc, char *argv[])
{
	int fd, seed;
	long mod_id, page_size;
	char *end;
	size_t page_offset, map_size;
	void *addr;
	uint8_t *usr_buf;
	uint8_t *sh_buf;
	char dev_name[32];
	long size;
	off_t offset, map_offset;
	struct timeval s_time, e_time, time_diff;
	long long latency = 0;
	modinfo_t mil = {0};
	modinfo_t *mi = &mil;
	int ret;

	if (argc != 2 && argc != 4) {
		fprintf(stderr, "\nUsage:\t%s {modem-id} [address size]\n"
			"\tmodem-id : La9310 modem id\n"
			"\taddress <optional>  : Scratch/shared buffer address to access\n"
			"\tsize <optional>   : Size of buffer to access\n\n",
			argv[0]);
		return -1;
	}

	errno = 0;
	mod_id = strtol(argv[1], &end, 0);
	if (errno || end == argv[1] || *end || mod_id < 0 || mod_id > INT_MAX) {
		fprintf(stderr, "Invalid modem ID: %s\n", argv[1]);
		return EXIT_FAILURE;
	}
	page_size = sysconf(_SC_PAGESIZE);
	if (page_size <= 0) {
		perror("sysconf(_SC_PAGESIZE)");
		return EXIT_FAILURE;
	}
	snprintf(dev_name, sizeof(dev_name), "/dev/%s%ld", LA9310_DEV_NAME_PREFIX, mod_id);

	fd = open(dev_name, O_RDWR);
	if (-1 == fd) {
		perror(dev_name);
		return -1;
	}
	if (argc == 4) {
		errno = 0;
		offset = strtol(argv[2], &end, 0);
		if (errno == ERANGE || end == argv[2] || *end || offset < 0) {
			fprintf(stderr, "Invalid scratch address: %s\n", argv[2]);
			close(fd);
			return EXIT_FAILURE;
		}
		size = strtol(argv[3], &end, 0);
		if (errno == ERANGE || end == argv[3] || *end)
			size = 0;
	} else {
		ret = ioctl(fd, IOCTL_LA93XX_MODINFO_GET, (modinfo_t *) &mil);
		if (ret < 0) {
			printf("IOCTL_LA93XX_MODINFO_GET failed.\n");
			close(fd);
			return -1;
		}
		offset = mi->scratchbuf.host_phy_addr;
		/* The driver bounds-checks the page-rounded VMA length. */
		size = mi->scratchbuf.size - mi->scratchbuf.size % page_size;
	}

	if (size <= 0 || offset < 0 || offset > LONG_MAX - size) {
		fprintf(stderr, "Invalid scratch range (address %#lx, size %ld)\n",
			(unsigned long)offset, size);
		close(fd);
		return -1;
	}

	usr_buf = malloc(size);

	if (!usr_buf) {
		perror("malloc");
		close(fd);
		return EXIT_FAILURE;
	}

	page_offset = offset % page_size;
	map_offset = offset - page_offset;
	map_size = page_offset + size;
	addr = mmap(NULL, map_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, map_offset);
	if (addr == MAP_FAILED) {
		fprintf(stderr, "%s mmap offset %#lx length %zu: %s\n",
			dev_name, (unsigned long)map_offset, map_size, strerror(errno));
		close(fd);
		free(usr_buf);
		return -1;
	}

	sh_buf = (uint8_t *)addr + page_offset;

	/* Accessing shared buffer */
	printf("shared buf address = %#lx len = %ld\n", offset, size);
	printf("Memset to %#lx len = %ld\n", offset, size);

	seed = 1;

	gettimeofday(&s_time, 0x0);

	for (int count = 0; count < 16; count++)
		memset(sh_buf, seed, size);

	gettimeofday(&e_time, 0x0);
	latency = find_time_diff(&time_diff, &e_time, &s_time);

	printf("Time taken to access shared buffer : %llu usec\n", latency);

	/* Accessing user buffer */
	printf("User buf address = %p len = %ld\n", usr_buf, size);
	printf("Memset to %p len = %ld\n", usr_buf, size);

	seed = 1;

	gettimeofday(&s_time, 0x0);

	for (int count = 0; count < 16; count++)
		memset(usr_buf, seed, size);

	gettimeofday(&e_time, 0x0);
	latency = find_time_diff(&time_diff, &e_time, &s_time);

	printf("Time taken to access user buffer : %llu usec\n", latency);
	munmap(addr, map_size);
	free(usr_buf);
	close(fd);

	return 0;
}
