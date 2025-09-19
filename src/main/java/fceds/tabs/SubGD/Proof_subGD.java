package fceds.tabs.SubGD;

import java.util.ArrayList;
import java.util.List;

public class Proof_subGD {
    private Vector c;
    private Vector d;
    private List<SingleProof_subGD> proofs_PPE = new ArrayList<>();
    private List<SingleProof_subGD> proofs_MME = new ArrayList<>();
    private List<SingleProof_subGD> proofs_QE = new ArrayList<>();

    public Proof_subGD(Vector c,Vector d,List<SingleProof_subGD> proofs_PPE,
                       List<SingleProof_subGD> proofs_MME,List<SingleProof_subGD> proofs_QE){
        this.c = c;
        this.d = d;
        this.proofs_PPE = proofs_PPE;
        this.proofs_MME = proofs_MME;
        this.proofs_QE = proofs_QE;
    }

    public List<SingleProof_subGD> getProofs_PPE() {
        return proofs_PPE;
    }

    public List<SingleProof_subGD> getProofs_MME() {
        return proofs_MME;
    }

    public List<SingleProof_subGD> getProofs_QE() {
        return proofs_QE;
    }
}
