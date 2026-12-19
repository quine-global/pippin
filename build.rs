//! Generates FFI bindings for the small slice of FFmpeg (libavcodec /
//! libavutil) the video decoder uses. Bindings are produced against the
//! installed headers so struct layouts always match the linked libraries.

use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=FFMPEG_DIR");
    let mut include_paths = Vec::new();
    if let Some(dir) = env::var_os("FFMPEG_DIR").map(PathBuf::from) {
        link_static_ffmpeg(&dir);
        include_paths.push(dir.join("include"));
    } else {
        for lib in ["libavcodec", "libavutil"] {
            let found = pkg_config::Config::new()
                .probe(lib)
                .unwrap_or_else(|e| panic!("pkg-config could not find {lib}: {e}"));
            include_paths.extend(found.include_paths);
        }
    }

    let mut builder = bindgen::Builder::default()
        .header_contents(
            "ffmpeg.h",
            "#include <libavcodec/avcodec.h>\n\
             #include <libavutil/hwcontext.h>\n\
             #include <libavutil/imgutils.h>\n\
             #include <libavutil/pixdesc.h>\n\
             #include <libavutil/log.h>\n",
        )
        .allowlist_function("avcodec_.*")
        .allowlist_function("av_packet_.*")
        .allowlist_function("av_frame_.*")
        .allowlist_function("av_hwdevice_.*")
        .allowlist_function("av_hwframe_transfer_data")
        .allowlist_function("av_buffer_.*")
        .allowlist_function("av_new_packet")
        .allowlist_function("av_malloc")
        .allowlist_function("av_mallocz")
        .allowlist_function("av_free")
        .allowlist_function("av_strerror")
        .allowlist_function("av_get_pix_fmt_name")
        .allowlist_function("av_log_set_level")
        .allowlist_type("AVPixelFormat")
        .allowlist_type("AVHWDeviceType")
        .allowlist_type("AVColorSpace")
        .allowlist_type("AVColorRange")
        .allowlist_var("AV_INPUT_BUFFER_PADDING_SIZE")
        .allowlist_var("AV_CODEC_FLAG_.*")
        .allowlist_var("AV_CODEC_FLAG2_.*")
        .allowlist_var("FF_THREAD_.*")
        .allowlist_var("AV_LOG_.*")
        .allowlist_var("AV_FRAME_FLAG_.*")
        .allowlist_var("AVERROR_.*")
        .constified_enum_module("AVPixelFormat")
        .constified_enum_module("AVHWDeviceType")
        .constified_enum_module("AVCodecID")
        .layout_tests(false)
        .generate_comments(false);
    for p in &include_paths {
        builder = builder.clang_arg(format!("-I{}", p.display()));
    }
    let bindings = builder.generate().expect("bindgen failed for FFmpeg headers");

    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("ffmpeg.rs");
    bindings.write_to_file(out).expect("writing FFmpeg bindings");
}

/// Links a static FFmpeg from an install prefix (`FFMPEG_DIR`), such as a
/// minimal build for a self-contained macOS app, without pkg-config: the
/// libraries and frameworks a static link needs come from the prefix's own
/// `.pc` files.
fn link_static_ffmpeg(dir: &std::path::Path) {
    let lib_dir = dir.join("lib");
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    // libavcodec depends on libavutil, so it comes first.
    for lib in ["avcodec", "avutil"] {
        println!("cargo:rustc-link-lib=static={lib}");
    }
    for pc in ["libavcodec.pc", "libavutil.pc"] {
        let path = lib_dir.join("pkgconfig").join(pc);
        println!("cargo:rerun-if-changed={}", path.display());
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {}: {e}", path.display()));
        // A static-only build lists them under Libs, a shared one under
        // Libs.private; ${libdir} and FFmpeg's own libraries are linked above.
        let libs = text.lines().filter_map(|l| l.strip_prefix("Libs:").or_else(|| l.strip_prefix("Libs.private:")));
        let mut words = libs.flat_map(str::split_whitespace);
        while let Some(w) = words.next() {
            if w == "-framework" {
                if let Some(f) = words.next() {
                    println!("cargo:rustc-link-lib=framework={f}");
                }
            } else if let Some(l) = w.strip_prefix("-l")
                && !l.starts_with("av")
            {
                println!("cargo:rustc-link-lib={l}");
            } else if let Some(p) = w.strip_prefix("-L")
                && !p.contains("${")
            {
                println!("cargo:rustc-link-search=native={p}");
            }
        }
    }
}
