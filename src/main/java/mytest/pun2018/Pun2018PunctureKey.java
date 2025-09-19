package mytest.pun2018;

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
public class Pun2018PunctureKey implements Serializable {
    private Element KP01;
    private Element KP02;
    private Element KP03;
    private Element KP04;

    //    public Pun2018PunctureKey(Element KP01, Element KP02, Element KP03, Element KP04){
//        this.KP01 = KP01;
//        this.KP02 = KP02;
//        this.KP03 = KP03;
//        this.KP04 = KP04;
//
//    }
    public Integer getBytesLen() {
        Integer len = 0;
        len += this.KP01.toBytes().length;
        len += this.KP02.toBytes().length;
        len += this.KP03.toBytes().length;
        len += this.KP04.toBytes().length;
        return len;
    }
}
