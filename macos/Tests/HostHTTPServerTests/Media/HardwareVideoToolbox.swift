import CoreMedia
import CoreVideo
import Foundation
import VideoToolbox

/// Test-side preconditions for the hardware VideoToolbox encoders production requires.
enum HardwareVideoToolbox {
    /// Whether this host can create a hardware-accelerated H.264 encoder session, matching the
    /// encoder production uses for H.264 sessions.
    static var h264HardwareEncoderAvailable: Bool {
        HardwareVideoToolbox.supportsHardwareEncoder(kCMVideoCodecType_H264)
    }

    /// Whether this host can create a hardware-accelerated HEVC encoder session, matching the
    /// encoder production uses for TailVision H.265 sessions.
    static var hevcHardwareEncoderAvailable: Bool {
        HardwareVideoToolbox.supportsHardwareEncoder(kCMVideoCodecType_HEVC)
    }

    private static func supportsHardwareEncoder(_ codecType: CMVideoCodecType) -> Bool {
        let attributes: [CFString: Any] = [
            kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange,
            kCVPixelBufferIOSurfacePropertiesKey: [:]
        ]
        let specification: [CFString: Any] = [
            kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder: true
        ]
        var session: VTCompressionSession?
        let status = VTCompressionSessionCreate(
            allocator: nil,
            width: 640,
            height: 480,
            codecType: codecType,
            encoderSpecification: specification as CFDictionary,
            imageBufferAttributes: attributes as CFDictionary,
            compressedDataAllocator: nil,
            outputCallback: { _, _, _, _, _ in },
            refcon: nil,
            compressionSessionOut: &session
        )
        guard status == noErr, let session else { return false }
        VTCompressionSessionInvalidate(session)
        return true
    }
}
