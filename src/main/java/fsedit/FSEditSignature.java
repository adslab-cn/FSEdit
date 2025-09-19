package fsedit;

import fsedit.aeq.AEQSignature;
import fsedit.pes.PESCiphertext;
import fsedit.pes.PESSignature;
import it.unisa.dia.gas.jpbc.Element;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;

@Getter
@Setter
public class FSEditSignature implements Serializable {
    transient ArrayList<Element> Xi;
    byte[][]byteXi;
    transient ArrayList<Element> Yi;
    byte[][]byteYi;
    transient ArrayList<Element> Zi;
    byte[][]byteZi;
    AEQSignature u;
    AEQSignature n;
    PESSignature sigma;
    PESCiphertext cs;
    transient byte[] aesBufcs;

    transient String tao;
    transient List<byte[]> msgByte;
    transient String signPolicy;
    transient ArrayList<Element> zeTa_i;
    public FSEditSignature(ArrayList<Element> Xi, ArrayList<Element> Yi
            , ArrayList<Element> Zi, AEQSignature u, AEQSignature n, PESSignature sigma, PESCiphertext cs, byte[] aesBufcs){
        this.Xi = Xi;
        this.byteXi = new byte[this.Xi.size()][];
        for(int i=0;i<this.Xi.size();i++){
            this.byteXi[i] = this.Xi.get(i).toBytes();
        }
        this.Yi = Yi;
        this.byteYi = new byte[this.Yi.size()][];
        for(int i=0;i<this.Yi.size();i++){
            this.byteYi[i] = this.Yi.get(i).toBytes();
        }
        this.Zi = Zi;
        this.byteZi = new byte[this.Zi.size()][];
        for(int i=0;i<this.Zi.size();i++){
            this.byteZi[i] = this.Zi.get(i).toBytes();
        }
        this.u =u;
        this.n=n;
        this.sigma=sigma;
        this.cs=cs;
        this.aesBufcs =aesBufcs;
    }

    public FSEditSignature(ArrayList<Element> Yi
            , ArrayList<Element> Zi, AEQSignature u, AEQSignature n, PESCiphertext cs, byte[] aesBufcs){
        this.Yi = Yi;
        this.byteYi = new byte[this.Yi.size()][];
        for(int i=0;i<this.Yi.size();i++){
            this.byteYi[i] = this.Yi.get(i).toBytes();
        }
        this.Zi = Zi;
        this.byteZi = new byte[this.Zi.size()][];
        for(int i=0;i<this.Zi.size();i++){
            this.byteZi[i] = this.Zi.get(i).toBytes();
        }
        this.u =u;
        this.n=n;
        this.cs=cs;
        this.aesBufcs =aesBufcs;
    }




}
