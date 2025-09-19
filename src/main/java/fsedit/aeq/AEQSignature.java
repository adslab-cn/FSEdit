package fsedit.aeq;

import it.unisa.dia.gas.jpbc.Element;
import lombok.Getter;
import lombok.Setter;

import java.io.Serializable;
import java.util.ArrayList;

@Getter
@Setter
public class AEQSignature implements Serializable {
    transient Element Y0;
    byte[] byteY0;
    transient Element Y1;
    byte[] byteY1;
    transient Element Y2;
    byte[] byteY2;
    transient ArrayList<Element> M;
    public AEQSignature(Element Y0,Element Y1,Element Y2){
        this.Y0 = Y0;
        this.byteY0 = this.Y0.toBytes();
        this.Y1 = Y1;
        this.byteY1 = this.Y1.toBytes();
        this.Y2 = Y2;
        this.byteY2 = this.Y2.toBytes();
    }

   public int getLen(){
        int len = byteY0.length+byteY1.length+byteY2.length;
        return len;
    }
}
