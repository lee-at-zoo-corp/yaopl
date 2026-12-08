#ifndef OPL_SIF_DMA_H
#define OPL_SIF_DMA_H

#define SIF_DMA_ALIGNMENT 16u

// SIF DMA transfers whole 16-byte quadwords. Reserve room for a partial last one.
#define SIF_DMA_ROUND_UP(size) (((size) + SIF_DMA_ALIGNMENT - 1u) & ~(SIF_DMA_ALIGNMENT - 1u))

#endif
