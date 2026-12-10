#include <cstdint>

namespace Corpus {

// 1. Embedded POD Struct Composition
struct Transform2D {
    float x;
    float y;
    float scale;
};

// 2. Empty Base Optimization (EBO) tag
struct EmptyTag {};

// 3. 4-Level Single Inheritance + ICF-foldable getter + dead/unreferenced field
class IObject : public EmptyTag {
public:
    virtual ~IObject() = default;
    virtual uint32_t GetObjectKind() const = 0;
};

class CNode : public IObject {
public:
    explicit CNode(uint32_t uid)
        : m_uid(uid), m_deadUnreferencedPadding(0), m_enabled(true) {}

    ~CNode() override = default;

    uint32_t GetObjectKind() const override { return 1u; }
    virtual uint32_t GetChannelOrUid() const { return m_uid; }
    virtual bool IsNodeEnabled() const { return m_enabled; }

protected:
    uint32_t m_uid;
    int32_t  m_deadUnreferencedPadding; // Intentionally never read -> tests honest FN / dead-field gaps!
    bool     m_enabled;
};

class CSpatialNode : public CNode {
public:
    CSpatialNode(uint32_t uid, float x, float y)
        : CNode(uid), m_transform{x, y, 1.0f} {}

    ~CSpatialNode() override = default;

    uint32_t GetObjectKind() const override { return 2u; }

    virtual void Translate(float dx, float dy) {
        m_transform.x += dx * m_transform.scale;
        m_transform.y += dy * m_transform.scale;
    }

protected:
    Transform2D m_transform;
};

class CPhysicsBody : public CSpatialNode {
public:
    CPhysicsBody(uint32_t uid, float mass, double restitution)
        : CSpatialNode(uid, 0.0f, 0.0f),
          m_mass(mass),
          m_invMass(mass > 0.0f ? (1.0f / mass) : 0.0f),
          m_restitution(restitution),
          m_collisionMask(0xFFu) {}

    ~CPhysicsBody() override = default;

    uint32_t GetObjectKind() const override { return 3u; }

    virtual float IntegrateVelocity(float dt) {
        m_transform.x += (dt * m_invMass) * 9.81f;
        m_restitution *= 0.999;
        return m_transform.x;
    }

    virtual uint64_t GetCollisionMask() const { return m_collisionMask; }

private:
    float    m_mass;
    float    m_invMass;
    double   m_restitution;
    uint64_t m_collisionMask;
};

// 4. Unrelated class with an ICF-identical virtual getter (`return [rcx+8]`) to stress-test `/OPT:ICF`!
class CAudioBus {
public:
    explicit CAudioBus(uint32_t channelId)
#ifdef CORPUS_V2_EVOLUTION
        : m_channelId(channelId), m_gainDb(-3.0f), m_muted(false), m_limiterCeiling(-0.5) {}
#else
        : m_channelId(channelId), m_gainDb(-3.0f), m_muted(false) {}
#endif

    virtual ~CAudioBus() = default;
    virtual uint32_t GetChannelId() const { return m_channelId; } // Byte-identical to CNode::GetChannelOrUid!
    virtual float MixSample(float inSample) {
#ifdef CORPUS_V2_EVOLUTION
        const float raw = m_muted ? 0.0f : (inSample * m_gainDb);
        return raw > static_cast<float>(m_limiterCeiling) ? raw : static_cast<float>(m_limiterCeiling);
#else
        return m_muted ? 0.0f : (inSample * m_gainDb);
#endif
    }

private:
    uint32_t m_channelId;
    float    m_gainDb;
    bool     m_muted;
#ifdef CORPUS_V2_EVOLUTION
    double   m_limiterCeiling;
#endif
};

// 5. Multiple Inheritance with non-zero secondary base offsets & adjustor thunks
class ITickable {
public:
    virtual ~ITickable() = default;
    virtual void OnTick(float dt) = 0;
};

class ICollidable {
public:
    virtual ~ICollidable() = default;
    virtual uint64_t TestOverlap(uint64_t mask) const = 0;
};

class CRigidCollider : public CSpatialNode, public ITickable, public ICollidable {
public:
    CRigidCollider(uint32_t uid, float radius, CAudioBus* impactBus)
        : CSpatialNode(uid, 1.0f, 2.0f),
          m_radius(radius),
          m_layerFlags(0x7700ull),
          m_impactAudio(impactBus) {}

    ~CRigidCollider() override = default;

    void OnTick(float dt) override {
        m_radius += dt * 0.01f;
        if (m_impactAudio) {
            m_impactAudio->MixSample(m_radius);
        }
    }

    uint64_t TestOverlap(uint64_t mask) const override {
        return (m_layerFlags & mask) ^ (static_cast<uint64_t>(m_uid) * 0x100000001B3ull);
    }

private:
    float      m_radius;
    uint64_t   m_layerFlags;
    CAudioBus* m_impactAudio;
};

// 6. Virtual Diamond Inheritance
class CNetState {
public:
    CNetState() : m_sequence(100) {}
    virtual ~CNetState() = default;
    virtual uint32_t NextSequence() { return ++m_sequence; }
protected:
    uint32_t m_sequence;
};

class CNetReader : public virtual CNetState {
public:
    CNetReader() : m_bitsRead(0) {}
    ~CNetReader() override = default;
    virtual int32_t PullBits(int32_t n) { m_bitsRead += n; return m_bitsRead; }
protected:
    int32_t m_bitsRead;
};

class CNetWriter : public virtual CNetState {
public:
    CNetWriter() : m_bitsWritten(0) {}
    ~CNetWriter() override = default;
    virtual int32_t PushBits(int32_t n) { m_bitsWritten += n; return m_bitsWritten; }
protected:
    int32_t m_bitsWritten;
};

class CNetPacket : public CNetReader, public CNetWriter {
public:
    CNetPacket() : m_checksum(0xCBF29CE484222325ull) {}
    ~CNetPacket() override = default;
    virtual uint64_t FinalizeChecksum() {
        m_checksum ^= static_cast<uint64_t>(m_bitsRead + m_bitsWritten + m_sequence);
        return m_checksum;
    }
private:
    uint64_t m_checksum;
};

} // namespace Corpus

// Opaque C entrypoints that exercise every class under aggressive `/O2 /Ob2` and `/LTCG` optimization
extern "C" {

__declspec(dllexport) double ExerciseCorpusWorkload(uint32_t seed, float dt) {
    auto* bus  = new Corpus::CAudioBus(seed + 1);
    auto* body = new Corpus::CPhysicsBody(seed + 2, 12.5f, 0.85);
    auto* rig  = new Corpus::CRigidCollider(seed + 3, 4.0f, bus);
    auto* pkt  = new Corpus::CNetPacket();

    body->Translate(1.5f, -0.5f);
    const float v = body->IntegrateVelocity(dt);
    rig->OnTick(dt);
    const uint64_t ov = rig->TestOverlap(body->GetCollisionMask());
    pkt->PullBits(32);
    pkt->PushBits(64);
    const uint64_t cs = pkt->FinalizeChecksum() + bus->GetChannelId() + body->GetChannelOrUid();

    const double result = static_cast<double>(v) + static_cast<double>(ov ^ cs);

    delete pkt;
    delete rig;
    delete body;
    delete bus;
    return result;
}

} // extern "C"
