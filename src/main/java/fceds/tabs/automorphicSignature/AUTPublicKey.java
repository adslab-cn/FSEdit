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
public class AUTPublicKey implements Serializable {
    private transient Element Gx;
    byte[] GxByte;
    private transient Element Hx;
    byte[] HxByte;

    public AUTPublicKey(Element Gx, Element Hx) {
        this.Gx = Gx;
        this.GxByte = this.Gx.toBytes();
        this.Hx = Hx;
        this.HxByte = this.Hx.toBytes();
    }
    public int getLen(){
        int len = GxByte.length+HxByte.length;
        return len;
    }
}
