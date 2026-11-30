use ark_vrf::reexports::{
    ark_ec::AffineRepr,
    ark_serialize::{self, CanonicalDeserialize, CanonicalSerialize},
};
use ark_vrf::{
    CanonicalDeserializeExact, IoPair, pedersen::PedersenSuite, ring::RingSuite,
    suites::bandersnatch,
};
use bandersnatch::{
    AffinePoint, BandersnatchSha512Ell2, Input, Output, PublicKey, RingProof, RingSetup, SecretKey,
    ThinProof, TinyProof,
};

const RING_SIZE: usize = 1023;

// This is the Tiny VRF signature as described in section 1.5
// of the Bandersnatch VRF specification
#[derive(CanonicalSerialize, CanonicalDeserialize)]
struct TinyVrfSignature {
    output: Output,
    proof: TinyProof,
}

// This is the Thin VRF signature as described in section 1.5
// of the Bandersnatch VRF specification
#[derive(CanonicalSerialize, CanonicalDeserialize)]
struct ThinVrfSignature {
    output: Output,
    proof: ThinProof,
}

// This is the Ring VRF signature as described in section 1.5
// of the Bandersnatch VRF specification
#[derive(CanonicalSerialize, CanonicalDeserialize)]
struct RingVrfSignature {
    output: Output,
    // This contains both the Pedersen proof and actual ring proof.
    proof: RingProof,
}

// "Static" ring proof parameters.
fn ring_setup() -> &'static RingSetup {
    use std::sync::OnceLock;
    static SETUP: OnceLock<RingSetup> = OnceLock::new();
    SETUP.get_or_init(|| {
        use bandersnatch::PcsParams;
        use std::{fs::File, io::Read};
        let manifest_dir =
            std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is not set");
        let filename = format!("{}/data/zcash-srs-2-11-uncompressed.bin", manifest_dir);
        let mut file = File::open(filename).unwrap();
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).unwrap();
        let pcs_params = PcsParams::deserialize_uncompressed_unchecked(&mut &buf[..]).unwrap();
        RingSetup::from_pcs_params(RING_SIZE, pcs_params).unwrap()
    })
}

fn seed_from_index(idx: usize) -> [u8; 32] {
    let mut seed = [0u8; 32];
    seed[..8].copy_from_slice(&idx.to_le_bytes());
    seed
}

// Construct VRF Input Point from arbitrary data (section 1.6.2)
fn vrf_input_point(vrf_input_data: &[u8]) -> Input {
    Input::new(vrf_input_data).unwrap()
}

// Prover actor.
struct Prover {
    pub prover_idx: usize,
    pub secret: SecretKey,
    pub ring: Vec<PublicKey>,
}

impl Prover {
    pub fn new(ring: Vec<PublicKey>, prover_idx: usize) -> Self {
        Self {
            prover_idx,
            secret: SecretKey::from_seed(seed_from_index(prover_idx)).with_hedged_nonce(),
            ring,
        }
    }

    /// VRF output hash.
    pub fn vrf_output(&self, vrf_input_data: &[u8]) -> [u8; 32] {
        let input = vrf_input_point(vrf_input_data);
        let output = self.secret.output(input);
        output.hash::<32>()
    }

    /// Anonymous VRF signature.
    ///
    /// Used for tickets submission.
    pub fn ring_vrf_sign(&self, vrf_input_data: &[u8], aux_data: &[u8]) -> Vec<u8> {
        let input = vrf_input_point(vrf_input_data);
        let output = self.secret.output(input);

        // Proof construction
        let setup = ring_setup();
        let prover_key = setup.prover_key(&self.ring).unwrap();
        let prover = setup
            .ring_context()
            .ring_prover(prover_key, self.prover_idx);
        let io = IoPair { input, output };
        let proof = self.secret.prove_ring(io, aux_data, &prover);

        // Output and Ring Proof bundled together (as per section 1.5)
        let signature = RingVrfSignature { output, proof };
        let mut buf = Vec::new();
        signature.serialize_compressed(&mut buf).unwrap();
        buf
    }

    /// Non-Anonymous VRF signature.
    ///
    /// Used for ticket claiming during block production.
    /// Not used with Safrole test vectors.
    pub fn tiny_vrf_sign(&self, vrf_input_data: &[u8], aux_data: &[u8]) -> Vec<u8> {
        let input = vrf_input_point(vrf_input_data);
        let output = self.secret.output(input);

        let io = IoPair { input, output };
        let proof = self.secret.prove_tiny(io, aux_data);

        // Output and Tiny Proof bundled together (as per section 1.5)
        let signature = TinyVrfSignature { output, proof };
        let mut buf = Vec::new();
        signature.serialize_compressed(&mut buf).unwrap();
        buf
    }

    /// Non-Anonymous VRF signature with a Thin VRF proof.
    ///
    /// On the same VRF input, it attributes a ring signature to the signer key
    /// (section 4.3).
    pub fn thin_vrf_sign(&self, vrf_input_data: &[u8], aux_data: &[u8]) -> Vec<u8> {
        let input = vrf_input_point(vrf_input_data);
        let output = self.secret.output(input);

        let io = IoPair { input, output };
        let proof = self.secret.prove_thin(io, aux_data);

        // Output and Thin Proof bundled together (as per section 1.5)
        let signature = ThinVrfSignature { output, proof };
        let mut buf = Vec::new();
        signature.serialize_compressed(&mut buf).unwrap();
        buf
    }
}

type RingCommitment = ark_vrf::ring::RingCommitment<BandersnatchSha512Ell2>;

// Verifier actor.
struct Verifier {
    pub commitment: RingCommitment,
    pub ring: Vec<PublicKey>,
}

impl Verifier {
    fn new(ring: Vec<PublicKey>) -> Self {
        let verifier_key = ring_setup().verifier_key(&ring).unwrap();
        let commitment = verifier_key.commitment();
        Self { ring, commitment }
    }

    /// Anonymous VRF signature verification.
    ///
    /// Used for tickets verification.
    ///
    /// On success returns the VRF output hash.
    pub fn ring_vrf_verify(
        &self,
        vrf_input_data: &[u8],
        aux_data: &[u8],
        signature: &[u8],
    ) -> Result<[u8; 32], ()> {
        let signature =
            RingVrfSignature::deserialize_compressed_exact(signature).map_err(|_| ())?;

        let input = vrf_input_point(vrf_input_data);
        let output = signature.output;

        let setup = ring_setup();

        // The verifier key is reconstructed from the commitment and the constant
        // verifier key component of the SRS in order to verify some proof.
        // As an alternative we can construct the verifier key using the
        // RingSetup::verifier_key() method, but is more expensive.
        // In other words, we prefer computing the commitment once, when the keyset changes.
        let verifier_key = setup.verifier_key_from_commitment(self.commitment.clone());
        let verifier = setup.ring_context().ring_verifier(verifier_key);
        let io = IoPair { input, output };
        if signature.proof.verify(io, aux_data, &verifier).is_err() {
            println!("Ring signature verification failure");
            return Err(());
        }
        println!("Ring signature verified");

        // This truncated hash is the actual value used as ticket-id/score in JAM
        let vrf_output_hash: [u8; 32] = output.hash::<32>();
        println!(" vrf-output-hash: {}", hex::encode(vrf_output_hash));
        Ok(vrf_output_hash)
    }

    /// Non-Anonymous VRF signature verification.
    ///
    /// Used for ticket claim verification during block import.
    /// Not used with Safrole test vectors.
    ///
    /// On success returns the VRF output hash.
    pub fn tiny_vrf_verify(
        &self,
        vrf_input_data: &[u8],
        aux_data: &[u8],
        signature: &[u8],
        signer_key_index: usize,
    ) -> Result<[u8; 32], ()> {
        let signature =
            TinyVrfSignature::deserialize_compressed_exact(signature).map_err(|_| ())?;

        let input = vrf_input_point(vrf_input_data);
        let output = signature.output;

        let public = &self.ring[signer_key_index];
        let io = IoPair { input, output };
        if public.verify_tiny(io, aux_data, &signature.proof).is_err() {
            println!("Tiny signature verification failure");
            return Err(());
        }
        println!("Tiny signature verified");

        // This is the actual value used as ticket-id/score
        // NOTE: as far as vrf_input_data is the same, this matches the one produced
        // using the ring-vrf (regardless of aux_data).
        let vrf_output_hash: [u8; 32] = output.hash::<32>();
        println!(" vrf-output-hash: {}", hex::encode(vrf_output_hash));
        Ok(vrf_output_hash)
    }

    /// Non-Anonymous VRF signature verification with a Thin VRF proof.
    ///
    /// On success returns the VRF output hash.
    pub fn thin_vrf_verify(
        &self,
        vrf_input_data: &[u8],
        aux_data: &[u8],
        signature: &[u8],
        signer_key_index: usize,
    ) -> Result<[u8; 32], ()> {
        let signature =
            ThinVrfSignature::deserialize_compressed_exact(signature).map_err(|_| ())?;

        let input = vrf_input_point(vrf_input_data);
        let output = signature.output;

        let public = &self.ring[signer_key_index];
        let io = IoPair { input, output };
        if public.verify_thin(io, aux_data, &signature.proof).is_err() {
            println!("Thin signature verification failure");
            return Err(());
        }
        println!("Thin signature verified");

        let vrf_output_hash: [u8; 32] = output.hash::<32>();
        println!(" vrf-output-hash: {}", hex::encode(vrf_output_hash));
        Ok(vrf_output_hash)
    }
}

macro_rules! measure_time {
    ($func_name:expr, $func_call:expr) => {{
        let start = std::time::Instant::now();
        let result = $func_call;
        let duration = start.elapsed();
        println!("* Time taken by {}: {:?}", $func_name, duration);
        result
    }};
}

fn print_point(name: &str, p: AffinePoint) {
    println!("------------------------------");
    println!("[{name}]");
    println!("X: {}", p.x);
    println!("Y: {}", p.y);
    let mut buf = Vec::new();
    p.serialize_compressed(&mut buf).unwrap();
    println!("Compressed: 0x{}", hex::encode(buf));
}

fn print_points() {
    println!("==============================");
    print_point("Group Base", AffinePoint::generator());
    print_point("Blinding Base", BandersnatchSha512Ell2::BLINDING_BASE);
    print_point("Accumulator Base", BandersnatchSha512Ell2::ACCUMULATOR_BASE);
    print_point("Ring Padding", BandersnatchSha512Ell2::PADDING);
    println!("==============================");
}

fn main() {
    print_points();

    let mut ring: Vec<_> = (0..RING_SIZE)
        .map(|i| SecretKey::from_seed(seed_from_index(i)).public_key())
        .collect();
    let prover_key_index = 3;

    // Any key can be replaced with the padding point
    ring[2] = PublicKey::padding();
    ring[7] = PublicKey::padding();

    let prover = Prover::new(ring.clone(), prover_key_index);
    let verifier = Verifier::new(ring);

    let vrf_input_data = b"foo";

    //--- Anonymous VRF

    let aux_data = b"bar";

    // Prover signs some data.
    let ring_signature = measure_time! {
        "ring-vrf-sign",
        prover.ring_vrf_sign(vrf_input_data, aux_data)
    };

    // Verifier checks it without knowing who is the signer.
    let ring_vrf_output_hash = measure_time! {
        "ring-vrf-verify",
        verifier.ring_vrf_verify(vrf_input_data, aux_data, &ring_signature).unwrap()
    };

    //--- Non anonymous VRF

    let other_aux_data = b"hello";

    // Prover signs the same vrf-input data (we want the output to match)
    // But different aux data.
    let tiny_signature = measure_time! {
        "tiny-vrf-sign",
        prover.tiny_vrf_sign(vrf_input_data, other_aux_data)
    };

    // Verifier checks the signature knowing the signer identity.
    let tiny_vrf_output_hash = measure_time! {
        "tiny-vrf-verify",
        verifier.tiny_vrf_verify(vrf_input_data, other_aux_data, &tiny_signature, prover_key_index).unwrap()
    };

    // Must match
    assert_eq!(ring_vrf_output_hash, tiny_vrf_output_hash);

    //--- Non anonymous VRF with a Thin VRF proof

    let thin_signature = measure_time! {
        "thin-vrf-sign",
        prover.thin_vrf_sign(vrf_input_data, other_aux_data)
    };

    // A valid signature on the same VRF input attributes the ring signature
    // to the signer key.
    let thin_vrf_output_hash = measure_time! {
        "thin-vrf-verify",
        verifier.thin_vrf_verify(vrf_input_data, other_aux_data, &thin_signature, prover_key_index).unwrap()
    };

    assert_eq!(ring_vrf_output_hash, thin_vrf_output_hash);

    // We don't need to produce a signature to get the vrf output
    let vrf_output_hash = prover.vrf_output(vrf_input_data);
    assert_eq!(vrf_output_hash, tiny_vrf_output_hash);
}
