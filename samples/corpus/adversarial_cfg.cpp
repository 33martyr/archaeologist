// Adversarial CFG & /GR- Structural Matching Evaluation Corpus (`AdversarialCFG_v1` vs `AdversarialCFG_v2`).
// Exercises:
//  1. Switch jump tables (8+ distinct cases)
//  2. Nested natural loops (loop_depth >= 2)
//  3. Large function (>450 x64 instructions, proving no 380-instruction truncation)
//  4. Silent VTable slot reordering (same slot count, swapped virtual methods)
//  5. Competing structurally identical `/GR-` twin classes (triggering Hungarian UncertainMatch margin)

#include <cstdint>

namespace adversarial {

static volatile uint64_t g_sink = 0;

// 1. Class with switch jump table, nested loops & a large >450-instruction routine
class CControlFlowStress {
public:
    virtual ~CControlFlowStress() = default;

    // 8-case switch jump table
    virtual uint32_t DispatchSwitch(uint32_t op, uint32_t a, uint32_t b) {
        switch (op) {
            case 0:  return (a + b) ^ state_a_;
            case 1:  return (a - b) + state_b_;
            case 2:  return (a * 3u) ^ (b << 2) ^ state_a_;
            case 3:  return (a ^ 0x5A5A1234u) + (b * 7u);
            case 4:  return ((a << 5) | (a >> 27)) + state_b_;
            case 5:  return (a + 0x1337u) * (b | 1u);
            case 6:  return (a ^ b) + (state_a_ * 11u);
            case 7:  return (a - state_b_) ^ (b + 0xCAFEu);
            case 8:  return (a + state_a_) + (b ^ state_b_);
            default: return state_a_ ^ state_b_;
        }
    }

    // Nested loops (depth >= 2)
    virtual uint64_t NestedLoopSum(uint32_t rows, uint32_t cols) {
        uint64_t acc = state_a_;
        for (uint32_t r = 0; r < rows; ++r) {
            uint64_t row_acc = r * 17u + state_b_;
            for (uint32_t c = 0; c < cols; ++c) {
                if (((r + c) & 1u) == 0u) {
                    row_acc += (c * 31u) ^ acc;
                } else {
                    row_acc ^= (r + c + 7u);
                }
            }
            acc += row_acc;
        }
        return acc;
    }

    // Deliberately large function (>450 instructions under /O2 /Ob0) via volatile unrolled ops
    virtual uint64_t LargeRoutine(uint64_t seed) {
        volatile uint64_t x = seed ^ state_a_;
        volatile uint64_t y = seed + state_b_;
#define STEP_BLOCK(K) \
        x = (x + (K)) ^ ((y << 3) | (y >> 61)); \
        y = (y * 33ull + (K)) ^ x; \
        if ((x & 0xFu) == ((K) & 0xFu)) { g_sink = x ^ y; }
        STEP_BLOCK(1);  STEP_BLOCK(2);  STEP_BLOCK(3);  STEP_BLOCK(4);
        STEP_BLOCK(5);  STEP_BLOCK(6);  STEP_BLOCK(7);  STEP_BLOCK(8);
        STEP_BLOCK(9);  STEP_BLOCK(10); STEP_BLOCK(11); STEP_BLOCK(12);
        STEP_BLOCK(13); STEP_BLOCK(14); STEP_BLOCK(15); STEP_BLOCK(16);
        STEP_BLOCK(17); STEP_BLOCK(18); STEP_BLOCK(19); STEP_BLOCK(20);
        STEP_BLOCK(21); STEP_BLOCK(22); STEP_BLOCK(23); STEP_BLOCK(24);
        STEP_BLOCK(25); STEP_BLOCK(26); STEP_BLOCK(27); STEP_BLOCK(28);
        STEP_BLOCK(29); STEP_BLOCK(30); STEP_BLOCK(31); STEP_BLOCK(32);
        STEP_BLOCK(33); STEP_BLOCK(34); STEP_BLOCK(35); STEP_BLOCK(36);
        STEP_BLOCK(37); STEP_BLOCK(38); STEP_BLOCK(39); STEP_BLOCK(40);
#undef STEP_BLOCK
        return x ^ y;
    }

private:
    uint32_t state_a_ = 0x10203040u;
    uint32_t state_b_ = 0x50607080u;
    uint64_t tag_ = 0xAABBCCDDEEFF0011ull;
};

// 2. Class whose VTable slots #1 and #2 are silently REORDERED in v2 (same slot count!)
class CReorderTarget {
public:
    virtual ~CReorderTarget() = default;

#ifndef ADVERSARIAL_V2
    virtual uint64_t ComputeAlpha(uint32_t n) {
        uint64_t s = seed_a_;
        for (uint32_t i = 0; i < n; ++i) {
            s = (s * 131ull) + (i ^ 0x55AAu);
        }
        return s + extra_a_;
    }

    virtual float ComputeBeta(float x, float y) {
        float acc = scale_b_;
        if (x > y) {
            acc = acc * x + y * 2.5f;
        } else {
            acc = acc * y - x * 1.25f;
        }
        return acc + bias_b_;
    }
#else
    // Swapped vtable order with identical slot count (3 slots total)!
    virtual float ComputeBeta(float x, float y) {
        float acc = scale_b_;
        if (x > y) {
            acc = acc * x + y * 2.5f;
        } else {
            acc = acc * y - x * 1.25f;
        }
        return acc + bias_b_;
    }

    virtual uint64_t ComputeAlpha(uint32_t n) {
        uint64_t s = seed_a_;
        for (uint32_t i = 0; i < n; ++i) {
            s = (s * 131ull) + (i ^ 0x55AAu);
        }
        return s + extra_a_;
    }
#endif

private:
    uint64_t seed_a_ = 42;
    uint64_t extra_a_ = 99;
    float scale_b_ = 1.5f;
    float bias_b_ = 0.25f;
};

// 3. Competing twin /GR- classes with identical structure & methods (forces Hungarian ambiguity margin < 0.06)
class CTwinAlpha {
public:
    virtual ~CTwinAlpha() = default;
    virtual int32_t Eval(int32_t x) { return (x * factor_) + offset_; }
    virtual void Reset() { factor_ = 3; offset_ = 7; }
private:
    int32_t factor_ = 3;
    int32_t offset_ = 7;
};

class CTwinBeta {
public:
    virtual ~CTwinBeta() = default;
    virtual int32_t Eval(int32_t x) { return (x * factor_) + offset_; }
    virtual void Reset() { factor_ = 3; offset_ = 7; }
private:
    int32_t factor_ = 3;
    int32_t offset_ = 7;
};

} // namespace adversarial

extern "C" __declspec(dllexport) uint64_t RunAdversarialSuite(uint32_t op, uint32_t n) {
    auto* cf = new adversarial::CControlFlowStress();
    auto* rt = new adversarial::CReorderTarget();
    auto* t1 = new adversarial::CTwinAlpha();
    auto* t2 = new adversarial::CTwinBeta();

    uint64_t res = cf->DispatchSwitch(op, n, 17u);
    res ^= cf->NestedLoopSum(4u, 4u);
    res ^= cf->LargeRoutine(n);
    res ^= rt->ComputeAlpha(n);
    res ^= static_cast<uint64_t>(rt->ComputeBeta(1.5f, 2.5f));
    res ^= static_cast<uint64_t>(t1->Eval(static_cast<int32_t>(n)));
    t1->Reset();
    res ^= static_cast<uint64_t>(t2->Eval(static_cast<int32_t>(n + 1)));
    t2->Reset();

    delete cf;
    delete rt;
    delete t1;
    delete t2;
    return res;
}
