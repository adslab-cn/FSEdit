package iuss.vrs;

import it.unisa.dia.gas.jpbc.Element;
import org.bouncycastle.crypto.CipherParameters;

import java.io.Serializable;
import java.util.List;

public class EVeRSignature implements CipherParameters,Serializable {
    private transient Element r;
    byte[] rByte;
    private transient Element z;
    byte[] zByte;
    private List<NIZKProof> P;
    private transient Integer proofLength;

    public Element getR() {
        return r;
    }

    public Element getZ() {
        return z;
    }

    public void setZ(Element z) {
        this.z = z;
    }

    public List<NIZKProof> getP() {
        return P;
    }

    public void setP(List<NIZKProof> p) {
        P = p;
    }

    public Integer getProofLength() {
        return proofLength;
    }

    public void setProofLength(Integer proofLength) {
        this.proofLength = proofLength;
    }

    public EVeRSignature(Element z, List<NIZKProof> P, Integer proofLength){
        this.z = z;
        this.zByte = this.z.toBytes();
        this.P = P;
        this.proofLength = proofLength;
    }
    public EVeRSignature(Element r,Element z, List<NIZKProof> P,Integer proofLength){
        this.r = r;
        this.rByte = this.r.toBytes();
        this.z = z;
        this.zByte = this.z.toBytes();
        this.P = P;
        this.proofLength = proofLength;
    }

    public void setR(Element r){
        this.r = r;
        this.rByte = this.r.toBytes();
    }
}
