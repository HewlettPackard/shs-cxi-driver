/* SPDX-License-Identifier: GPL-2.0 */
/* Copyright 2018-2020,2022,2024,2026 Hewlett Packard Enterprise Development LP */

/* ethtool private flags for the Cassini Ethernet driver */
#define CXI_ETH_PF_INTERNAL_LOOPBACK         BIT(0)  /* internal loopback, tx to rx */
#define CXI_ETH_PF_EXTERNAL_LOOPBACK         BIT(1)  /* external loopback, rx to tx */
#define CXI_ETH_PF_LLR                       BIT(2)
#define CXI_ETH_PF_PRECODING                 BIT(3)
#define CXI_ETH_PF_IFG_HPC                   BIT(4)
#define CXI_ETH_PF_ROCE_OPT                  BIT(5)  /* RoCE Cassini Optimizations */
#define CXI_ETH_PF_IGNORE_ALIGN              BIT(6)  /* ignore align interrupt */
#define CXI_ETH_PF_PML_REC                   BIT(7)  /* control pml recovery */
#define CXI_ETH_PF_LINKTRAIN                 BIT(8)  /* link training */
#define CXI_ETH_PF_REMOTE_FAULT_RECOVERY     BIT(9)  /* enable pml recovery for remote faults */
#define CXI_ETH_PF_USE_UNSUPPORTED_CABLE     BIT(10) /* allow link up with unsupported cable */
#define CXI_ETH_PF_FEC_MONITOR               BIT(11) /* Turn FEC Monitor on/off */
#define CXI_ETH_PF_ALD                       BIT(12) /* control auto lane degrade */
#define CXI_ETH_PF_IGNORE_MEDIA_ERROR        BIT(13) /* ignore media error */
#define CXI_ETH_PF_USE_SUPPORTED_SS200_CABLE BIT(14) /* allow link up with supported ss200 cable */
#define CXI_ETH_PF_LOS_LOL_HIDE              BIT(15) /* hide LOS/LOL down and link up fail cause */
#define CXI_ETH_PF_R1_LINK_PARTNER           BIT(16) /* R1 link partner */

/* c2 override flags */
#define CXI_ETH_PF_LOOPBACK_SERDES           BIT(0)  /* SerDes loopback */
#define CXI_ETH_PF_LOOPBACK_MEDIA            BIT(1)  /* Media side loopback in the transceiver */

/* c2 only flags */
#define CXI_ETH_PF_LOOPBACK_HOST             BIT(17) /* Host side loopback in the transceiver */
#define CXI_ETH_PF_LLR_FIXED_LOOP_TIME       BIT(18) /* use fixed LLR loop time value on backplane */

#define PRIV_FLAGS_COUNT 19
#define C2_ONLY_PRIV_FLAGS_COUNT 2

/* Ethtool loopback options for SL devices */
#define SL_LOOPBACK_MODE (CXI_ETH_PF_LOOPBACK_SERDES | CXI_ETH_PF_LOOPBACK_HOST | CXI_ETH_PF_LOOPBACK_MEDIA)

/* Ethtool loopback options for SBL devices */
#define SBL_LOOPBACK_MODE (CXI_ETH_PF_INTERNAL_LOOPBACK | CXI_ETH_PF_EXTERNAL_LOOPBACK)
