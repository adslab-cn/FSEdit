package fceds.tabs.automorphicSignature;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.io.Serializable;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class AUTSignature implements Serializable {
    private transient Element A;
    byte[] AByte;
    private transient Element C;
    byte[] CByte;
    private transient Element D;
    byte[] DByte;
    private transient Element R;
    byte[] RByte;
    private transient Element S;
    byte[] SByte;
    public AUTSignature(Element A,Element C,Element D,Element R,Element S){
        this.A =A;
        this.AByte = this.A.toBytes();
        this.C =C;
        this.CByte = this.C.toBytes();
        this.D =D;
        this.DByte = this.D.toBytes();
        this.R =R;
        this.RByte = this.R.toBytes();
        this.S =S;
        this.SByte = this.S.toBytes();
    }
}
