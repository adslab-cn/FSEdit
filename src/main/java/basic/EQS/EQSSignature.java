package basic.EQS;

import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.bouncycastle.crypto.CipherParameters;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.util.ArrayList;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class EQSSignature implements CipherParameters,Serializable {
    private transient Element Z1;
    byte[] byteZ1;

    private transient Element Z2;
    byte[] byteZ2;

    private transient Element Y;
    byte[] byteY;

    private transient Element Y1;
    byte[] byteY1;
    public transient ArrayList<Element> M;//消息

    public void setZ1( Element Z1){
        this.Z1 = Z1;
        this.byteZ1 =  this.Z1.toBytes();
    }
    public void setZ2( Element Z2){
        this.Z2 = Z2;
        this.byteZ2 =  this.Z2.toBytes();
    }
    public void setY( Element Y){
        this.Y = Y;
        this.byteY=  this.Y.toBytes();
    }
    public void setY1( Element Y1){
        this.Y1 = Y1;
        this.byteY1 =  this.Y1.toBytes();
    }

    public String toSring() {
        String res = "";
        res += new String(this.getZ1().toBytes()) + ",";
        res += new String(this.getZ2().toBytes()) + ",";
        res += new String(this.getY().toBytes()) + ",";
        res += new String(this.getY1().toBytes()) + ",";
        for (int i = 0; i < this.getM().size(); i++) {
            res += new String(this.getM().get(i).toBytes()) + ",";
        }
        return res;
    }
}
