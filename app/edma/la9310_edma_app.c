// SPDX-License-Identifier: BSD-3-Clause
/* Copyright 2024 NXP
 */

#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <linux/types.h>
#include <la9310_modinfo.h>
#include <imx_edma_api.h>

int ch_num = 1;
int dir, sg_en = 0, nb_desc = 0;
static bool host_supplied, modem_supplied;
uint32_t host_addr, mdm_addr, sz = DEFAULT_TXRX_SIZE;
uint32_t edma_base_addr = IMX8MP_DMA_BASE_ADDR;
uint32_t edma_reg_size = IMX8MP_DMA_REG_SPACE_SIZE;
uint32_t ll_base_addr = LL_TABLE_ADDR;

void print_usage_message(void)
{
	printf("Usage: ./la9310_edma_app [options]\n");
	printf("\n");
	printf("options: -r (read), -w (write), by default it is write\n");
	printf("\t -c: Current channel number - default 1\n");
	printf("\t -b: PCI EDMA base address\n");
	printf("\t -l: PCI EDMA register space size\n");
	printf("\t -t: Enable scatter/gather (1)\n");
	printf("\t -n: Number of scatter/gather descriptors\n");
	printf("\t -h: Host address (default: iqflood from la9310_modem_info)\n");
	printf("\t -m: Modem address (default: tcmu from la9310_modem_info)\n");
	printf("\t -s: Transfer length - default 0x20\n");
	printf("\t Read-> Dma transfer from Ep to RC\n");
	printf("\t Write-> Dma transfer from RC to EP\n");
	fflush(stdout);
}

void validate_cli_args(int argc, char *argv[])
{
	int opt;
	char *endp = NULL;

	while ((opt = getopt(argc, argv, "c:b:l:h:m:s:t:n:rw")) != -1) {
		switch (opt) {
		case 'c':
			ch_num = atoi(optarg);
			break;
		case 'b':
			edma_base_addr = strtoull(optarg, &endp, 0);
			if ((endp && 0 != *endp)) {
				printf("Invalid memory address: %s\n", optarg);
				print_usage_message();
				exit(2);
			}
			break;
		case 'l':
			edma_reg_size = strtoull(optarg, &endp, 0);
			if ((endp && 0 != *endp)) {
				printf("Invalid memory address: %s\n", optarg);
				print_usage_message();
				exit(2);
			}
			break;
		case 'h':
		case 'm': {
			unsigned long long addr = strtoull(optarg, &endp, 0);

			if (endp == optarg || *endp || addr > UINT32_MAX) {
				fprintf(stderr, "Invalid 32-bit DMA address: %s\n", optarg);
				exit(EXIT_FAILURE);
			}
			if (opt == 'h') {
				host_addr = addr;
				host_supplied = true;
			} else {
				mdm_addr = addr;
				modem_supplied = true;
			}
			break;
		}
		case 's':
			sz = strtoull(optarg, &endp, 0);
			if ((endp && 0 != *endp)) {
				printf("Invalid memory address: %s\n", optarg);
				print_usage_message();
				exit(2);
			}
			break;
		case 't':
			sg_en = atoi(optarg);
			break;
		case 'n':
			nb_desc = atoi(optarg);
			break;
		case 'r':
			dir = 1;
			break;
		case 'w':
			dir = 0;
			break;
		default:
			print_usage_message();
			exit(EXIT_FAILURE);
		}
		endp = NULL;
	}
}

static int dma_init(void)
{
	modinfo_t mi = {0};
	char dev_name[32];
	int fd;

	if (host_supplied && modem_supplied)
		return 0;

	snprintf(dev_name, sizeof(dev_name), "/dev/%s0", LA9310_DEV_NAME_PREFIX);
	fd = open(dev_name, O_RDWR);
	if (fd < 0) {
		perror(dev_name);
		return -1;
	}
	if (ioctl(fd, IOCTL_LA93XX_MODINFO_GET, &mi) < 0) {
		perror("IOCTL_LA93XX_MODINFO_GET");
		close(fd);
		return -1;
	}
	close(fd);

	if ((!host_supplied && mi.iqflood.host_phy_addr > UINT32_MAX) ||
	    (!modem_supplied && mi.tcmu.host_phy_addr > UINT32_MAX)) {
		fprintf(stderr, "Modem info address exceeds the 32-bit EDMA API range\n");
		return -1;
	}
	if (!host_supplied)
		host_addr = mi.iqflood.host_phy_addr;
	if (!modem_supplied)
		mdm_addr = mi.tcmu.host_phy_addr;
	return 0;
}

int main(int argc, char *argv[])
{
	uint32_t s_addr, d_addr;
	int dma_status;
	host_desc_t *h_desc;
	mdm_desc_t *m_desc;

	validate_cli_args(argc, argv);

	if (dma_init())
		return EXIT_FAILURE;
	if (sg_en && nb_desc <= 0) {
		fprintf(stderr, "Scatter/gather requires a positive descriptor count\n");
		return EXIT_FAILURE;
	}
	if (pci_dma_mem_init(edma_base_addr, edma_reg_size, ll_base_addr, nb_desc, sg_en))
		return EXIT_FAILURE;

	if (sg_en) {
		h_desc = calloc(nb_desc, sizeof(*h_desc));
		m_desc = calloc(nb_desc, sizeof(*m_desc));
		if (!h_desc || !m_desc) {
			perror("descriptor allocation");
			free(m_desc);
			free(h_desc);
			pci_dma_mem_deinit(edma_reg_size, nb_desc);
			return EXIT_FAILURE;
		}

		for (int i=0; i<nb_desc; i++) {
			h_desc[i].addr = host_addr + sz*i;
			m_desc[i].addr = mdm_addr + sz*i;
			h_desc[i].size = sz;
			m_desc[i].size = sz;
		}

		pci_dma_sg_configure(h_desc, m_desc, nb_desc, dir);
		free(m_desc);
		free(h_desc);
		s_addr = ll_base_addr;
		d_addr = -1;
	} else {
		if (!dir) {
			s_addr = host_addr;
			d_addr = mdm_addr;
		} else {
			s_addr = mdm_addr;
			d_addr = host_addr;
		}

	}
	if (!dir)
		pci_dma_write(s_addr, d_addr, sz, ch_num, sg_en);
	else
		pci_dma_read(s_addr, d_addr, sz, ch_num, sg_en);

	do {
		dma_status = pci_dma_completed(ch_num, dir);

		if (dma_status == -2) {
			printf("Dma Halted due to some error\n");
			break;
		}
	} while(dma_status);
	pci_dma_mem_deinit(edma_reg_size, nb_desc);

	return dma_status ? EXIT_FAILURE : EXIT_SUCCESS;
}
