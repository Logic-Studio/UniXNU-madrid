//! Emit two actual NativeMetal PresentDrawable batches without a GPU backend.
use metal_plan::{CacheOwnershipTracker, CommandPlan, MemoryLimits, ResourceRegistry};
use native_metal_schema::*;
use std::io::{self, Write};

fn drawable(id: u64, width: u32, height: u32, va: u64) -> Vec<u8> {
    let mut registry = ResourceRegistry::new(21, MemoryLimits::default());
    let stride = (width * 4 + 255) & !255;
    let mut visibility = ResourceRegistry::default_visibility_for(CoherencyMode::OwnedCoherent, false);
    visibility.capability_flags = visibility_flags::SCANOUT_COMPATIBLE;
    let desc = NmResourceDescriptor {
        token: NmResourceToken { id, generation: 2, kind: ResourceKind::Texture2D as u16, flags: 0 },
        gpu_addr: NmGpuAddress {
            va, address_space_generation: 21, size_bytes: u64::from((stride * height + 16383) & !16383),
            align_bytes: 16384, flags: 0,
        },
        visibility,
        layout: ImageLayout::ScanoutLinear as u16,
        pixel_format: PixelFormat::Bgra8Unorm as u16,
        width,
        height,
        stride_bytes: stride,
    };
    let target = registry.register_resource(desc, None, None).unwrap();
    let mut cache = CacheOwnershipTracker::default();
    let mut plan = CommandPlan::new(100 + id, BackendKind::XnuAdreno, 0, batch_flags::RELEASE_NO_SAMPLING);
    plan.add_fence_dependency(NmFenceDependency {
        token: NmFenceToken {
            backend_kind: BackendKind::XnuAdreno as u32,
            ctx_id: 0x2000 + id as u32, generation: 31, value: 500 + id,
        },
        op_kind: FenceOpKind::Wait as u32,
        stage_mask: stage_mask::ALL_COMMANDS,
    });
    // PresentDrawable accepts the phone's geometry, independent of the
    // upstream fixed-resolution tablet GOP scanout path.
    plan.present_drawable(target);
    let frozen = plan.freeze_to_batch(&registry, &mut cache, 31).unwrap();
    let header = validate_command_batch(&frozen.batch_bytes, 21).unwrap();
    assert_eq!((header.command_count, header.resource_count, header.reloc_count, header.fence_count), (2, 1, 1, 1));
    assert_eq!(header.total_bytes, 384);
    frozen.batch_bytes
}

fn main() -> io::Result<()> {
    let mut output = io::stdout().lock();
    output.write_all(&drawable(1, 1208, 2624, 0x1_1000_0000))?;
    output.write_all(&drawable(2, 596, 976, 0x1_2000_0000))?;
    output.flush()
}
